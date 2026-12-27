//! cpal/WASAPI 宿主访问与进程级 COM 套间归属守卫。
//!
//! 根因设计说明：
//! - cpal 0.18 在 Windows 上把 `IMMDeviceEnumerator` 缓存在进程级 `OnceLock` 中，而 STA COM 初始化保存在
//!   首个调用线程的 `thread_local!` 里，并在该线程退出时执行 `CoUninitialize()`；
//! - 一旦首次音频枚举发生在短生命周期线程（如测试线程、一次性探测线程），创建线程退出会销毁 COM 套间，
//!   之后任意线程复用静态枚举器接口指针就会触发 `0xC0000005` 访问违例；
//! - 因此在任何 cpal 宿主访问前拉起一条常驻（`park` 不退出）的线程完成 cpal WASAPI 初始化，
//!   使静态枚举器所属 STA 套间与进程同寿；所有业务线程统一经本模块入口访问 cpal。
//!
//! @author kongweiguang

/// 获取受 COM 套间归属保护的默认 cpal 宿主。
#[cfg(feature = "desktop")]
pub(crate) fn default_cpal_host() -> cpal::Host {
    ensure_windows_wasapi_com_owner();
    cpal::default_host()
}

/// 在 Windows 上确保 cpal 的进程级 WASAPI 枚举器由常驻 STA 线程创建并持久存活。
#[cfg(all(feature = "desktop", windows))]
pub(crate) fn ensure_windows_wasapi_com_owner() {
    use std::{
        sync::{Once, mpsc},
        thread,
    };

    use cpal::traits::HostTrait as _;

    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let spawned = thread::Builder::new()
            .name("nndesk-wasapi-com".to_owned())
            .spawn(move || {
                // 这里必须直接调用 `cpal::default_host()`，避免重入上面的 `Once`。
                // 触发 cpal 静态枚举器与当前线程 COM STA 套间初始化后永久挂起，
                // 确保该线程的 `thread_local!` 析构永不执行 `CoUninitialize()`。
                let _ = cpal::default_host().output_devices();
                let _ = ready_tx.send(());
                loop {
                    thread::park();
                }
            });
        match spawned {
            Ok(_) => {
                let _ = ready_rx.recv();
            }
            Err(_) => {
                // 极端资源耗尽无法派生常驻线程时退回当前线程初始化，至少不阻塞调用方。
                let _ = cpal::default_host().output_devices();
            }
        }
    });
}

/// 非 Windows 平台无 STA COM 套间生命周期问题，保持空操作以统一调用入口。
#[cfg(all(feature = "desktop", not(windows)))]
pub(crate) fn ensure_windows_wasapi_com_owner() {}
