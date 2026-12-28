//! cpal 单线程 COM 执行边界的确定性单元测试：验证全部 job 固定在常驻非调用线程执行，
//! 且后端 panic 被转换为 `AppError` 后执行线程仍继续存活。
//!
//! @author kongweiguang

use std::thread;

use nndesk_application::AppError;

use super::with_store;

/// 验证多个独立调用始终落到同一个非调用线程，避免 cpal 静态 COM 枚举器跨套间/随调用线程退出失效。
#[test]
fn cpal_executor_serializes_jobs_on_one_persistent_non_caller_thread() {
    let caller = thread::current().id();
    let first = with_store("记录 cpal 执行线程", |_| Ok(thread::current().id()))
        .expect("首个 job 应执行成功");
    let second = with_store("记录 cpal 执行线程", |_| Ok(thread::current().id()))
        .expect("第二个 job 应执行成功");

    assert_ne!(first, caller, "cpal 操作不得在业务调用线程执行");
    assert_eq!(first, second, "全部 cpal 操作必须固定由同一个常驻线程执行");
}

/// 验证 cpal 内部 panic 会变成携带上下文的 `AppError::Media`，且不会杀死执行线程或污染后续调用。
#[test]
fn cpal_executor_converts_panic_to_error_and_keeps_worker_alive() {
    let before = with_store("panic 前健康检查", |_| Ok(thread::current().id()))
        .expect("panic 前执行器应可用");

    let err = with_store::<(), _>("模拟 cpal COM 查询", |_| -> Result<(), AppError> {
        panic!("simulated-com-failure")
    })
    .expect_err("闭包 panic 必须转换为 AppError");
    let message = match err {
        AppError::Media(message) => message,
        other => panic!("预期 Media 错误，实际为 {other:?}"),
    };
    assert!(message.contains("模拟 cpal COM 查询"));
    assert!(message.contains("simulated-com-failure"));

    let after = with_store("panic 后健康检查", |_| Ok(thread::current().id()))
        .expect("panic 后执行器必须继续服务");
    assert_eq!(before, after, "panic 后必须留在同一常驻线程继续处理 job");
}
