//! macOS 访达（Finder）`NSPasteboardItemDataProvider` 延迟虚拟文件承诺管理器与本地文件剪贴板读取器。
//!
//! 设计架构：
//! - 跨平台缓存与防回环核心由 `virtual_file_source::promise_cache::PasteboardPromiseStageCache` 统一实现
//!   （同 `offer_id` 缓存二次秒贴、`org.nspasteboard.TransientType` 瞬态豁免、`changeCount` 自回环抑制、会话结束递归清理）；
//! - 在 `#[cfg(target_os = "macos")]` 下经 C ABI 驱动 `mac_pasteboard_promise.m` 中的 `NNDeskPasteboardPromiseProvider`
//!   向 `NSPasteboard.generalPasteboard` 注册延迟 `public.file-url` 承诺，并在撤回/析构时安全释放；
//! - 在非 macOS 平台上保持完整类型签名可用，非纯状态操作诚实返回 `InfraError::Unsupported`。
//!
//! @author kongweiguang

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

pub use crate::platform::virtual_file_source::promise_cache::{
    MAC_PASTEBOARD_FILE_URL_UTI, MAC_PASTEBOARD_LEGACY_ORIGIN_TYPE, MAC_PASTEBOARD_ORIGIN_UTI,
    MAC_PASTEBOARD_TRANSIENT_UTI, PasteboardPromiseStageCache,
    PasteboardPromiseTreeEntry as MacPasteboardTreeEntry,
};
use crate::{
    error::InfraError,
    platform::virtual_file_source::{VirtualClipboardWriteGuard, VirtualFileChunkSource},
};

/// 只读查询当前 macOS 系统粘贴板是否带本应用自有来源标记（新 UTI 或旧版兼容标记）。
///
/// 仅读取 `NSPasteboard` 类型列表元数据，不触发任何数据提供者；供轮询线程快速识别自回环。
pub fn mac_pasteboard_has_origin_marker() -> bool {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: 无入参只读 C 查询，内部使用 autoreleasepool 且不回调 Rust。
        unsafe { ffi::nndesk_mac_pb_has_origin_marker() != 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

/// 从 macOS 系统粘贴板读取本地文件/文件夹路径列表（支持空目录与目录 URL）。
///
/// 设计约束：
/// - 在调用方剪贴板专用工作线程同步执行，不 hop 主线程；
/// - 返回 `Result`，基础读取失败向上抛出以阻止上层推进轮询游标；单个未物化 promise 条目或非法路径跳过并告警；
/// - 条数与 Windows 后端对齐，最多返回 `MAX_CLIPBOARD_FILES_COUNT` 个路径。
pub fn read_mac_pasteboard_file_urls() -> Result<Vec<PathBuf>, InfraError> {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;

        let max_count = crate::platform::clipboard_files::MAX_CLIPBOARD_FILES_COUNT;
        let mut raw_paths: *mut *mut std::ffi::c_char = std::ptr::null_mut();
        let mut count: usize = 0;
        let mut skipped: usize = 0;
        let mut truncated = false;
        // SAFETY: 所有输出指针均为当前栈上有效可写内存；C 侧只分配数组与 NUL 结尾字符串，由下方配对释放。
        let status = unsafe {
            ffi::nndesk_mac_pb_read_file_urls(
                max_count,
                &mut raw_paths,
                &mut count,
                &mut skipped,
                &mut truncated,
            )
        };
        let mut paths = Vec::new();
        if status == 0 && !raw_paths.is_null() {
            for index in 0..count {
                // SAFETY: 读取数组第 `index` 项指针，数组长度由 C 侧返回为 `count`。
                let raw = unsafe { *raw_paths.add(index) };
                if raw.is_null() {
                    skipped = skipped.saturating_add(1);
                    continue;
                }
                // SAFETY: `raw` 指向 C 侧 strdup 的 NUL 结尾字符串，释放前保持有效。
                match unsafe { CStr::from_ptr(raw) }.to_str() {
                    Ok(value) if !value.is_empty() => paths.push(PathBuf::from(value)),
                    _ => skipped = skipped.saturating_add(1),
                }
            }
        }
        if !raw_paths.is_null() {
            // SAFETY: 与 `nndesk_mac_pb_read_file_urls` 返回的 malloc 数组严格配对释放。
            unsafe { ffi::nndesk_mac_pb_free_file_urls(raw_paths, count) };
        }
        if truncated {
            tracing::warn!(
                max_count,
                "macOS 剪贴板文件列表超过上限，已截断超出部分"
            );
        }
        if skipped > 0 {
            tracing::warn!(
                skipped,
                "macOS 剪贴板包含未物化文件承诺或不可读条目，已跳过"
            );
        }
        if status != 0 {
            return Err(InfraError::Clipboard {
                reason: format!("读取 macOS NSPasteboard 文件列表失败（状态码 {status}）"),
            });
        }
        Ok(filter_macos_clipboard_paths(paths))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(Vec::new())
    }
}

/// 过滤 macOS 剪贴板读取到的路径：跳过符号链接、未下载 iCloud 占位文件、缺失/不可读目录并输出告警。
#[cfg(target_os = "macos")]
fn filter_macos_clipboard_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut filtered = Vec::with_capacity(paths.len());
    for path in paths {
        let file_name = path.file_name().and_then(|name| name.to_str());
        if file_name.is_some_and(|name| name.starts_with('.') && name.ends_with(".icloud")) {
            tracing::warn!(
                path = %path.display(),
                "macOS 剪贴板路径为未下载 iCloud 占位文件，已跳过"
            );
            continue;
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    tracing::warn!(
                        path = %path.display(),
                        "macOS 剪贴板路径为符号链接，已跳过"
                    );
                    continue;
                }
                if meta.is_dir()
                    && let Err(error) = std::fs::read_dir(&path)
                {
                    tracing::warn!(
                        %error,
                        path = %path.display(),
                        "macOS 剪贴板文件夹不可读取（可能缺少 TCC 文件夹权限），已跳过"
                    );
                    continue;
                }
                filtered.push(path);
            }
            Err(error) => {
                if let Some(placeholder) = macos_icloud_placeholder_path(&path)
                    && std::fs::symlink_metadata(&placeholder).is_ok()
                {
                    tracing::warn!(
                        path = %path.display(),
                        placeholder = %placeholder.display(),
                        "macOS 剪贴板文件为未下载 iCloud 占位文件，已跳过"
                    );
                } else {
                    tracing::warn!(
                        %error,
                        path = %path.display(),
                        "macOS 剪贴板路径无法读取或不存在，已跳过"
                    );
                }
            }
        }
    }
    filtered
}

/// 推导可见 iCloud 文件路径对应的 `.<name>.icloud` 隐藏占位文件名。
#[cfg(target_os = "macos")]
fn macos_icloud_placeholder_path(path: &std::path::Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    let parent = path.parent()?;
    Some(parent.join(format!(".{name}.icloud")))
}

/// 测试辅助：写入/清空系统粘贴板文件 URL 条目（仅用于验证 macOS 读取端集成行为）。
#[doc(hidden)]
#[cfg(target_os = "macos")]
pub fn macos_pasteboard_test_set_file_urls(
    paths: &[PathBuf],
    include_promise_item: bool,
    with_origin_marker: bool,
) -> Result<(), InfraError> {
    use std::ffi::CString;

    let mut owned: Vec<CString> = Vec::with_capacity(paths.len());
    for path in paths {
        let raw = path.to_str().ok_or_else(|| InfraError::Clipboard {
            reason: format!("测试路径不是合法 UTF-8：{}", path.display()),
        })?;
        owned.push(CString::new(raw).map_err(|_| InfraError::Clipboard {
            reason: "测试路径包含 NUL，无法写入粘贴板".to_owned(),
        })?);
    }
    let ptrs: Vec<*const std::ffi::c_char> = owned.iter().map(|p| p.as_ptr()).collect();
    // SAFETY: 指针数组仅在本次 FFI 调用期间有效，C 侧只读取。
    let status = unsafe {
        ffi::nndesk_mac_pb_test_set_file_urls(
            ptrs.len(),
            if ptrs.is_empty() {
                std::ptr::null()
            } else {
                ptrs.as_ptr()
            },
            include_promise_item,
            with_origin_marker,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(InfraError::Clipboard {
            reason: format!("写入测试粘贴板内容失败（状态码 {status}）"),
        })
    }
}

/// macOS `NSPasteboard` 延迟虚拟文件承诺会话管理器（线程安全 `Send + Sync`，主控端与被控端对称复用）。
pub struct MacPasteboardPromiseManager {
    cache: Arc<PasteboardPromiseStageCache>,
    provider_raw: Mutex<usize>,
}

impl MacPasteboardPromiseManager {
    /// 以指定会话暂存根目录构造延迟粘贴板承诺管理器。
    pub fn new(stage_root: PathBuf) -> Self {
        Self {
            cache: Arc::new(PasteboardPromiseStageCache::new(stage_root)),
            provider_raw: Mutex::new(0),
        }
    }

    /// 返回底层跨平台暂存缓存协调器引用，便于诊断与单测核验。
    pub fn stage_cache(&self) -> &Arc<PasteboardPromiseStageCache> {
        &self.cache
    }

    /// 判断给定 `NSPasteboard.changeCount` 是否由本管理器自身挂载产生（用于轮询防回环）。
    pub fn should_suppress_change_count(&self, change_count: i64) -> bool {
        self.cache.should_suppress_change_count(change_count)
    }

    /// 向 macOS 系统粘贴板挂载新一轮远端虚拟文件/目录树延迟承诺，返回挂载后的系统剪贴板序列号。
    pub fn offer_virtual_tree(
        &self,
        offer_id: u64,
        top_names: Vec<String>,
        entries: Vec<MacPasteboardTreeEntry>,
        source: Arc<dyn VirtualFileChunkSource>,
    ) -> Result<Option<u64>, InfraError> {
        // 覆盖“撤回旧 provider/清空粘贴板 -> 写入新承诺 -> 登记新 changeCount”完整窗口，
        // 使并发轮询线程在系统写入完成前直接跳过，避免半挂载状态被误判为用户复制。
        let _write_guard = VirtualClipboardWriteGuard::enter();
        self.withdraw();
        let top_count = self
            .cache
            .install_offer(offer_id, top_names, entries, source)?;
        if top_count == 0 {
            return Ok(None);
        }

        #[cfg(target_os = "macos")]
        {
            let ctx_ptr = Arc::into_raw(Arc::clone(&self.cache)) as *mut std::ffi::c_void;
            let mut new_cc: i64 = -1;
            // SAFETY: `ctx_ptr` 由 `Arc::into_raw` 生成，所有权交由 Objective-C provider 并在其 `dealloc` 中通过 `release_cache_ctx` 唯一回收。
            let handle = unsafe {
                ffi::nndesk_mac_pb_promise_mount(
                    offer_id,
                    top_count,
                    ctx_ptr,
                    ffi::resolve_item_path_cb,
                    ffi::release_cache_ctx,
                    &mut new_cc,
                )
            };
            if handle.is_null() {
                if new_cc > 0 {
                    crate::platform::virtual_file_source::record_virtual_clipboard_sequence(
                        new_cc as u64,
                    );
                }
                self.cache.withdraw_current();
                return Err(InfraError::Clipboard {
                    reason: "挂载 macOS NSPasteboard 延迟文件承诺失败".to_owned(),
                });
            }
            self.cache.record_own_change_count(new_cc);
            *self.provider_raw.lock().unwrap_or_else(|p| p.into_inner()) = handle as usize;
            Ok((new_cc > 0).then_some(new_cc as u64))
        }

        #[cfg(not(target_os = "macos"))]
        {
            Err(InfraError::Unsupported {
                feature: "mac_pasteboard_promise",
                reason: "仅 macOS 平台支持 NSPasteboardItemDataProvider 系统粘贴板挂载".to_owned(),
            })
        }
    }

    /// 撤回当前挂载的延迟文件承诺（若粘贴板尚未被用户新复制覆盖则清空）并清理该批次暂存文件。
    ///
    /// 顺序约束：全程持有写入守卫；先取消在途拉流，再由 Objective-C 侧先撤回 provider 再清空
    /// 粘贴板标记并登记清空后的序列号，最后才删除暂存目录，避免访达粘贴进行中目录被提前删除，
    /// 也确保并发轮询在整个撤回窗口内判定为自身操作。
    pub fn withdraw(&self) {
        let _write_guard = VirtualClipboardWriteGuard::enter();
        let prev_handle = {
            let mut guard = self.provider_raw.lock().unwrap_or_else(|p| p.into_inner());
            let raw = *guard;
            *guard = 0;
            raw
        };
        let expected_cc = self.cache.own_change_count();
        self.cache.cancel_inflight();

        #[cfg(target_os = "macos")]
        if prev_handle != 0 {
            // SAFETY: `prev_handle` 由 `nndesk_mac_pb_promise_mount` 返回且通过互斥锁保证唯一消费一次。
            let cleared_cc = unsafe {
                ffi::nndesk_mac_pb_promise_withdraw(
                    prev_handle as *mut std::ffi::c_void,
                    expected_cc,
                )
            };
            if cleared_cc > 0 {
                crate::platform::virtual_file_source::record_virtual_clipboard_sequence(
                    cleared_cc as u64,
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (prev_handle, expected_cc);
        }
        self.cache.cleanup_active();
    }

    /// 会话关闭时撤回系统粘贴板承诺并递归清理全部暂存目录。
    pub fn shutdown_and_cleanup(&self) {
        self.withdraw();
        self.cache.cleanup_session_all();
    }
}

impl Drop for MacPasteboardPromiseManager {
    /// 析构时自动撤回系统粘贴板延迟承诺并递归清理会话暂存目录。
    fn drop(&mut self) {
        self.shutdown_and_cleanup();
    }
}

/// 读取 macOS `NSPasteboard` 中用户本地复制的真实文件路径列表（自动跳过本机延迟承诺与 `TransientType`）。
pub fn read_mac_pasteboard_local_files(skip_own_change_count: i64) -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; 64 * 1024];
        // SAFETY: `buf` 提供连续可写内存与准确长度上限。
        let len = unsafe {
            ffi::nndesk_mac_pb_read_local_file_paths(
                skip_own_change_count,
                buf.as_mut_ptr().cast::<std::ffi::c_char>(),
                buf.len(),
            )
        };
        if len == 0 || len >= buf.len() {
            return Vec::new();
        }
        let Ok(joined) = std::str::from_utf8(&buf[..len]) else {
            return Vec::new();
        };
        joined
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(PathBuf::from)
            .collect()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = skip_own_change_count;
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
mod ffi {
    use std::{
        ffi::{c_char, c_void},
        ptr,
        sync::Arc,
    };

    use super::PasteboardPromiseStageCache;

    pub(super) type ResolveCb =
        unsafe extern "C" fn(*const c_void, u64, usize, *mut c_char, usize) -> bool;
    pub(super) type ReleaseCtxCb = unsafe extern "C" fn(*mut c_void);

    unsafe extern "C" {
        /// 向 macOS `NSPasteboard.generalPasteboard` 挂载延迟虚拟文件承诺并返回保留句柄与新 `changeCount`。
        pub(super) fn nndesk_mac_pb_promise_mount(
            offer_id: u64,
            top_item_count: usize,
            rust_ctx: *mut c_void,
            resolve_fn: ResolveCb,
            release_ctx_fn: ReleaseCtxCb,
            out_change_count: *mut i64,
        ) -> *mut c_void;

        /// 撤回并释放先前挂载的 Objective-C 数据提供者，在 `changeCount` 未变时清空粘贴板。
        pub(super) fn nndesk_mac_pb_promise_withdraw(
            provider_handle: *mut c_void,
            expected_change_count: i64,
        ) -> i64;

        /// 只读检查当前粘贴板是否包含本应用自有来源标记（新合法 UTI 或旧版兼容标记）。
        pub(super) fn nndesk_mac_pb_has_origin_marker() -> i32;

        /// 读取系统粘贴板中已落地的 `public.file-url` 路径数组（malloc 分配，需配对释放）。
        pub(super) fn nndesk_mac_pb_read_file_urls(
            max_count: usize,
            out_paths: *mut *mut *mut c_char,
            out_count: *mut usize,
            out_skipped: *mut usize,
            out_truncated: *mut bool,
        ) -> i32;

        /// 释放 `nndesk_mac_pb_read_file_urls` 返回的 malloc 路径数组。
        pub(super) fn nndesk_mac_pb_free_file_urls(paths: *mut *mut c_char, count: usize);

        /// 测试辅助：向系统粘贴板写入文件 URL 条目（可选 legacy promise 与自有来源标记）。
        pub(super) fn nndesk_mac_pb_test_set_file_urls(
            count: usize,
            paths: *const *const c_char,
            include_promise_item: bool,
            with_origin_marker: bool,
        ) -> i32;

        /// 读取宿主机粘贴板中的本地真实文件路径列表（命中本机承诺或 `TransientType` 时跳过）。
        pub(super) fn nndesk_mac_pb_read_local_file_paths(
            skip_own_change_count: i64,
            out_buf: *mut c_char,
            out_cap: usize,
        ) -> usize;
    }

    /// 供 Objective-C `provideDataForType:` 在后台线程回调兑现第 `item_index` 个顶层承诺路径。
    pub(super) unsafe extern "C" fn resolve_item_path_cb(
        rust_ctx: *const c_void,
        offer_id: u64,
        item_index: usize,
        out_utf8_path: *mut c_char,
        out_cap: usize,
    ) -> bool {
        if rust_ctx.is_null() || out_utf8_path.is_null() || out_cap < 2 {
            return false;
        }
        let result = std::panic::catch_unwind(|| {
            // SAFETY: `rust_ctx` 在 provider 存活期内始终指向有效 `PasteboardPromiseStageCache`。
            let cache = unsafe { &*(rust_ctx.cast::<PasteboardPromiseStageCache>()) };
            let paths = cache.fulfill_offer(offer_id).ok()?;
            let target = paths.get(item_index)?;
            let utf8 = target.to_str()?.as_bytes();
            if utf8.len() + 1 > out_cap {
                return None;
            }
            // SAFETY: 已校验 `utf8.len() + 1 <= out_cap`，写入 UTF-8 路径及结尾 NUL。
            unsafe {
                ptr::copy_nonoverlapping(utf8.as_ptr(), out_utf8_path.cast::<u8>(), utf8.len());
                ptr::write(out_utf8_path.add(utf8.len()), 0);
            }
            Some(())
        });
        matches!(result, Ok(Some(())))
    }

    /// 供 Objective-C `dealloc` 唯一回收 `Arc<PasteboardPromiseStageCache>` 引用。
    pub(super) unsafe extern "C" fn release_cache_ctx(rust_ctx: *mut c_void) {
        if !rust_ctx.is_null() {
            // SAFETY: 与 `Arc::into_raw` 严格 1:1 配对。
            unsafe {
                drop(Arc::from_raw(
                    rust_ctx.cast::<PasteboardPromiseStageCache>(),
                ));
            }
        }
    }
}
