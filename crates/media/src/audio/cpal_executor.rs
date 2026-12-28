//! cpal 宿主访问、设备枚举与流生命周期的单线程执行边界。
//!
//! 根因设计说明：
//! 1. cpal 0.18 在 Windows 上把 `IMMDeviceEnumerator` 缓存在进程级 `OnceLock` 中，而 STA COM 初始化寄存在
//!    首次调用线程的 `thread_local!` 里，并在线程退出时配对执行 `CoUninitialize()`；若首次 cpal 调用发生在
//!    测试线程、短生命周期探测线程等宿主线程上，后续任何线程继续复用静态枚举器就会跨套间访问失效指针；
//! 2. cpal 的设备属性、配置查询与流构建/drop 内部还存在多处 `unwrap()`/`expect()`，直接调用会把后端 COM
//!    异常升级为业务线程 panic，无法转成 `AppError` 走重试或优雅降级；
//! 3. 因此进程内全部 cpal 宿主/设备/流操作都只在本模块的常驻单线程执行：该线程永不退出，使首次 cpal 调用
//!    建立的 STA 套间与进程同寿，并独占持有所有 `cpal::Stream`（包括 drop）；外部只持有可 `Send` 的流句柄，
//!    真实流对象从不跨线程移动或跨套间调用；
//! 4. 执行线程对每个 job 使用 `catch_unwind` 把 cpal 内部 panic 转换成带上下文的 `AppError::Media`，
//!    同时保持执行线程继续存活以服务后续调用；线程创建失败或通道关闭同样返回错误，绝不退化为在调用线程
//!    直接触碰 cpal 全局状态。
//!
//! @author kongweiguang

use std::{
    any::Any,
    collections::HashMap,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Mutex, mpsc},
    thread::{self, ThreadId},
};

use cpal::Host;
use nndesk_application::AppError;
use tracing::warn;

type Job = Box<dyn FnOnce(&mut CpalStreamStore) + Send + 'static>;

struct ExecutorRuntime {
    sender: mpsc::Sender<Job>,
    thread_id: ThreadId,
}

/// 进程级 cpal 执行器单例；惰性创建，失败时不写入缓存，便于资源恢复后重试。
static EXECUTOR: Mutex<Option<ExecutorRuntime>> = Mutex::new(None);

/// 仅由常驻执行线程持有的 cpal 流对象集合。
pub(crate) struct CpalStreamStore {
    next_id: u64,
    streams: HashMap<u64, cpal::Stream>,
}

impl CpalStreamStore {
    /// 创建空的流存储表；流 ID 从 1 开始递增且不回收复用，避免旧句柄误关闭新流。
    fn new() -> Self {
        Self {
            next_id: 1,
            streams: HashMap::new(),
        }
    }

    /// 在当前（执行器）线程登记已启动的 `cpal::Stream`，仅向外部返回可安全跨线程持有的句柄。
    pub(crate) fn register(&mut self, stream: cpal::Stream) -> CpalStreamHandle {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.streams.insert(id, stream);
        CpalStreamHandle { id }
    }

    /// 在当前（执行器）线程释放指定流；drop 内部 panic 被转换为错误而不是击穿执行线程。
    fn close(&mut self, id: u64) -> Result<(), AppError> {
        let Some(stream) = self.streams.remove(&id) else {
            return Ok(());
        };
        match catch_unwind(AssertUnwindSafe(move || drop(stream))) {
            Ok(()) => Ok(()),
            Err(payload) => Err(AppError::Media(format!(
                "释放 cpal 音频流内部异常：{}",
                panic_payload_text(payload)
            ))),
        }
    }
}

/// 跨线程持有的 cpal 音频流句柄：真实 `cpal::Stream` 始终留在常驻执行线程，
/// 句柄析构时同步（或执行线程内异步排队）回到执行线程完成 drop，保证 WASAPI COM 套间归属一致。
pub(crate) struct CpalStreamHandle {
    id: u64,
}

impl Drop for CpalStreamHandle {
    /// 句柄释放时把流关闭投递回 cpal 执行线程；若恰在执行线程内部释放则排队到后续 job，避免自锁。
    fn drop(&mut self) {
        let id = self.id;
        if is_executor_thread() {
            if let Err(err) = submit_job(Box::new(move |store| {
                if let Err(close_err) = store.close(id) {
                    warn!(stream_id = id, "异步释放 cpal 音频流失败：{close_err}");
                }
            })) {
                warn!(stream_id = id, "排队异步释放 cpal 音频流失败：{err}");
            }
            return;
        }
        if let Err(err) = with_store("释放 cpal 音频流", move |store| store.close(id)) {
            warn!(stream_id = id, "释放 cpal 音频流失败：{err}");
        }
    }
}

/// 在常驻执行线程上执行需要访问 cpal `Host` 的 job 并返回纯 Rust/可 `Send` 结果。
///
/// 闭包内拿到的 `Host` 与 `CpalStreamStore` 仅在执行线程有效，禁止把 `cpal::Device`/`cpal::Stream`
/// 等 COM 套间对象通过返回值带出；需要长期持有的流必须调用 `store.register(stream)` 换取句柄。
pub(crate) fn with_host<T, F>(label: &'static str, f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&Host, &mut CpalStreamStore) -> Result<T, AppError> + Send + 'static,
{
    with_store(label, move |store| {
        let host = cpal::default_host();
        f(&host, store)
    })
}

/// 在常驻执行线程上执行仅需流存储表的 job，并把闭包 panic 统一转换为 `AppError`。
fn with_store<T, F>(label: &'static str, f: F) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce(&mut CpalStreamStore) -> Result<T, AppError> + Send + 'static,
{
    debug_assert!(
        !is_executor_thread(),
        "禁止在 cpal 执行线程内同步重入执行器，避免自锁"
    );
    let (result_tx, result_rx) = mpsc::sync_channel::<Result<T, AppError>>(1);
    let job: Job = Box::new(move |store| {
        let outcome = catch_unwind(AssertUnwindSafe(|| f(store)));
        let result = match outcome {
            Ok(result) => result,
            Err(payload) => Err(AppError::Media(format!(
                "{label}失败：cpal 内部发生异常：{}",
                panic_payload_text(payload)
            ))),
        };
        // 调用方按约定同步等待本次结果；若调用方已提前退出则忽略发送失败，执行线程保持存活。
        let _ = result_tx.send(result);
    });
    submit_job(job)?;
    result_rx.recv().unwrap_or_else(|_| {
        Err(AppError::Media(format!(
            "{label}失败：cpal COM 执行线程已退出"
        )))
    })
}

/// 取回或惰性创建常驻 cpal 执行线程的发送端与线程标识。
///
/// 创建失败不写入 `EXECUTOR`，下一次调用可以重试；线程句柄立即分离，线程由 `mpsc::Receiver`
/// 阻塞接收 job 永久保活，确保 cpal 首次初始化建立的 COM 套间不会因线程退出而销毁。
fn executor_sender() -> Result<(mpsc::Sender<Job>, ThreadId), AppError> {
    let mut guard = EXECUTOR
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(runtime) = guard.as_ref() {
        return Ok((runtime.sender.clone(), runtime.thread_id));
    }

    let (sender, receiver) = mpsc::channel::<Job>();
    let worker = thread::Builder::new()
        .name("nndesk-cpal-com".to_owned())
        .spawn(move || run_worker(receiver))
        .map_err(|err| AppError::Media(format!("启动 cpal COM 执行线程失败：{err}")))?;
    let thread_id = worker.thread().id();
    // 常驻线程不参与 join，分离其 JoinHandle 即可让线程独立保活至进程退出。
    drop(worker);

    *guard = Some(ExecutorRuntime {
        sender: sender.clone(),
        thread_id,
    });
    Ok((sender, thread_id))
}

/// 向常驻执行线程提交一个 job；通道已关闭时明确返回错误而不是 panic。
fn submit_job(job: Job) -> Result<(), AppError> {
    let (sender, _) = executor_sender()?;
    sender
        .send(job)
        .map_err(|_| AppError::Media("cpal COM 执行线程通道已关闭".to_owned()))
}

/// 判断当前线程是否为常驻 cpal 执行线程，供流句柄析构避免同步自锁。
fn is_executor_thread() -> bool {
    let guard = EXECUTOR
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard
        .as_ref()
        .is_some_and(|runtime| runtime.thread_id == thread::current().id())
}

/// 常驻执行线程主循环：串行处理全部 cpal 操作，外层兜底捕获任何未预期 panic 以保持线程存活。
fn run_worker(receiver: mpsc::Receiver<Job>) {
    let mut store = CpalStreamStore::new();
    while let Ok(job) = receiver.recv() {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(|| job(&mut store))) {
            warn!(
                reason = %panic_payload_text(payload),
                "cpal COM 执行线程捕获到未预期 panic，继续保活以维持 STA 套间"
            );
        }
    }
}

/// 将 `catch_unwind` 捕获的非字符串化 panic 载荷安全转为日志/错误文本。
fn panic_payload_text(payload: Box<dyn Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<&'static str>() {
        (*message).to_owned()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "未知 panic 载荷（非字符串）".to_owned()
    }
}

#[cfg(test)]
#[path = "../../tests/suites/cpal_executor.rs"]
mod tests;
