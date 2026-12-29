//! Wave 4 基础设施层双向虚拟文件剪贴板回归测试：
//! 1. Windows 双虚表 COM（`IDataObject` `OFFSET=0` + `IDataObjectAsyncCapability` `OFFSET=-1`）
//!    指针偏移、`QueryInterface(IID_IUnknown)` 恒等性与跨线程 `AddRef/Release` 原子引用计数归零；
//! 2. 空目录项（`FILE_ATTRIBUTE_DIRECTORY`）、子目录相对路径与 `Seek(0, END) -> Seek(0, SET)` 探测兼容；
//! 3. `IStream::Read` 阻塞等待期间无锁 0ms 取消唤醒（解耦读锁，支持 `cancel_signal` 与 `EndOperation(E_ABORT)`）；
//! 4. `NNDeskVirtualClipboardOrigin` + 序列号自回环抑制（0 乒乓，且保留容量 32 的防回环指纹池）；
//! 5. macOS 延迟承诺缓存（`TransientType` 标记、同 `offer_id` 二次秒贴、`changeCount` 抑制与会话结束清理）。
//!
//! @author kongweiguang

mod ole_async_support;

use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use nndesk_application::ports::system::{ClipboardPayload, ClipboardPort};
use nndesk_infrastructure::error::InfraError;
use nndesk_infrastructure::platform::{
    clipboard::{ClipboardBackend, MemoryClipboardBackend, SystemClipboardPort},
    virtual_file_source::{
        SequentialVirtualFileStream, VirtualClipboardWriteGuard, VirtualFileDescriptor,
        VirtualFileError, VirtualSeekOrigin, WIN_VIRTUAL_CLIPBOARD_ORIGIN_FORMAT,
        is_own_virtual_clipboard_sequence, is_virtual_clipboard_origin_format,
        promise_cache::{
            MAC_PASTEBOARD_FILE_URL_UTI, MAC_PASTEBOARD_LEGACY_ORIGIN_TYPE,
            MAC_PASTEBOARD_ORIGIN_UTI, MAC_PASTEBOARD_TRANSIENT_UTI, PasteboardPromiseStageCache,
        },
    },
    win_virtual_file_drop::system_clipboard_has_virtual_origin_marker,
};
use ole_async_support::{CountingMemorySource, sample_promise_tree_entries};
use tempfile::tempdir;

#[test]
fn sequential_stream_supports_pre_read_seek_end_then_set_zero_size_probing() {
    let payload = b"size-probe-compatible-payload-1234567890".to_vec();
    let src = CountingMemorySource::new(vec![payload.clone()]);
    let desc = VirtualFileDescriptor::new("probe.bin", payload.len() as u64).expect("desc");
    let mut stream = SequentialVirtualFileStream::new(0, desc, src.clone());

    assert_eq!(
        stream.seek(VirtualSeekOrigin::End, 0).expect("seek end"),
        payload.len() as u64
    );
    assert_eq!(
        stream
            .seek(VirtualSeekOrigin::Current, 0)
            .expect("seek cur at end"),
        payload.len() as u64
    );
    assert_eq!(
        stream
            .seek(VirtualSeekOrigin::Start, 0)
            .expect("rewind start"),
        0
    );

    let mut out = vec![0u8; payload.len()];
    let n = stream.read_into(&mut out).expect("read after size probe");
    assert_eq!(n, payload.len());
    assert_eq!(out, payload);
    assert_eq!(src.cancel_calls.load(Ordering::Acquire), 0);
}

#[tokio::test]
async fn virtual_clipboard_origin_and_sequence_suppress_bidir_ping_pong_while_keeping_fingerprint_pool()
 {
    assert!(is_virtual_clipboard_origin_format(
        WIN_VIRTUAL_CLIPBOARD_ORIGIN_FORMAT
    ));
    assert!(is_virtual_clipboard_origin_format(
        "  nndeskvirtualclipboardorigin "
    ));

    let backend = Arc::new(MemoryClipboardBackend::new());
    let dyn_backend: Arc<dyn ClipboardBackend> = backend.clone();
    let port = SystemClipboardPort::with_backend(dyn_backend);

    // 1. 先写入一条远端文本，装填 32 槽防回环指纹池
    port.write(&ClipboardPayload::Text("keep-anti-loop-pool".to_owned()))
        .await
        .expect("write remote text");
    let saved_digest = port
        .last_suppressed_digest()
        .expect("lock ok")
        .expect("armed digest");

    // 2. 模拟本机挂载远端虚拟文件（置位 NNDeskVirtualClipboardOrigin + 登记序列号 301）
    backend.simulate_local_copy(None).expect("clear text");
    backend
        .simulate_local_file_copy(vec![PathBuf::from("C:\\MountedVirtual\\remote.zip")])
        .expect("simulate virtual hdrop");
    backend.simulate_virtual_origin_marker(true);
    backend.simulate_change_sequence(301);
    port.note_external_clipboard_write(Some(301));
    assert!(is_own_virtual_clipboard_sequence(301));

    // 轮询文件与文本均必须 0 乒乓跳过，且绝不能误清空 32 槽防回环指纹池
    assert_eq!(port.poll_changed_files().expect("poll files"), None);
    assert_eq!(port.poll_changed().await.expect("poll text"), None);
    assert_eq!(
        port.last_suppressed_digest().expect("lock ok"),
        Some(saved_digest)
    );

    // 即使标记被清除但序列号仍为自有 301，同样必须跳过防回环
    backend.simulate_virtual_origin_marker(false);
    assert_eq!(port.poll_changed_files().expect("poll files by seq"), None);

    // 3. 本地用户随后真实复制新文件（序列号推进至 302），必须正常放行上报对端
    backend.simulate_change_sequence(302);
    let real_local = vec![PathBuf::from("D:\\LocalWork\\slides.pptx")];
    backend
        .simulate_local_file_copy(real_local.clone())
        .expect("local copy");
    assert_eq!(
        port.poll_changed_files().expect("emit real local files"),
        Some(real_local)
    );
}

/// 校验 macOS 粘贴板类型名是否符合 AppKit 的 UTI 语法约束：
/// 非空、仅含 ASCII 字母数字与 `.-`、至少包含一个 `.`、起止均非分隔符且不出现空段；
/// 非合法 UTI 会被新版 AppKit 拒绝写入并在并发日志路径触发崩溃。
fn is_valid_mac_pasteboard_uti_name(value: &str) -> bool {
    !value.is_empty()
        && value.starts_with(|ch: char| ch.is_ascii_alphanumeric())
        && value.ends_with(|ch: char| ch.is_ascii_alphanumeric())
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '.' || ch == '-')
        && value.contains('.')
        && !value.contains("..")
}

/// 回归：Objective-C 写入端 `kNNDeskOriginType` 与 Rust 抑制/读取端 `MAC_PASTEBOARD_ORIGIN_UTI`
/// 分别硬编码了字符串字面量，必须始终相等，防止一端改名导致自回环抑制失效。
#[test]
fn mac_pasteboard_objc_and_rust_origin_utis_stay_in_sync() {
    let objc = include_str!("../src/platform/mac_pasteboard_promise.m").replace("\r\n", "\n");
    let decl = objc
        .split_once("static NSPasteboardType const kNNDeskOriginType")
        .expect("kNNDeskOriginType declaration")
        .1;
    let literal = decl
        .split_once("@\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value)
        .expect("kNNDeskOriginType literal string");
    assert_eq!(literal, MAC_PASTEBOARD_ORIGIN_UTI);
    assert!(is_valid_mac_pasteboard_uti_name(literal));
    assert_ne!(
        literal, WIN_VIRTUAL_CLIPBOARD_ORIGIN_FORMAT,
        "macOS 来源标记不得复用 Windows 私有格式名（非合法 UTI）"
    );

    // 旧版非标准 UTI 只读兼容：常量必须与 `.m` 中只读 legacy 常量一致，且不得与新 UTI 混用。
    let legacy_decl = objc
        .split_once("static NSPasteboardType const kNNDeskLegacyOriginType")
        .expect("kNNDeskLegacyOriginType declaration")
        .1;
    let legacy_literal = legacy_decl
        .split_once("@\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(value, _)| value)
        .expect("kNNDeskLegacyOriginType literal string");
    assert_eq!(legacy_literal, MAC_PASTEBOARD_LEGACY_ORIGIN_TYPE);
    assert_eq!(legacy_literal, WIN_VIRTUAL_CLIPBOARD_ORIGIN_FORMAT);
    assert!(!is_valid_mac_pasteboard_uti_name(legacy_literal));

    // 只读探测契约：同时识别新旧来源标记，且只能访问类型/changeCount 元数据，禁止数据读取与主线程 hop。
    let probe_fn = objc
        .split_once("int nndesk_mac_pb_has_origin_marker(void)")
        .expect("nndesk_mac_pb_has_origin_marker definition")
        .1;
    let probe_body = probe_fn
        .split_once("/// 逐项读取")
        .map(|(body, _)| body)
        .unwrap_or(probe_fn);
    assert!(probe_body.contains("kNNDeskOriginType"));
    assert!(probe_body.contains("kNNDeskLegacyOriginType"));
    assert!(probe_body.contains("[pb changeCount]"));
    for forbidden in [
        "dataForType:",
        "stringForType:",
        "readObjectsForClasses:",
        "nndesk_mac_pb_run_on_main",
        "dispatch_sync",
    ] {
        assert!(
            !probe_body.contains(forbidden),
            "只读来源探测不得调用 {forbidden}"
        );
    }
}

/// 自定义后端：把虚拟来源探测委托给全局写入守卫/自有序号/平台标记，
/// 用于验证 macOS 挂载守卫在轮询线程中能立即阻断读写窗口内的误判。
struct GuardAwareClipboardBackend {
    files: Vec<PathBuf>,
}

impl ClipboardBackend for GuardAwareClipboardBackend {
    fn read_raw(&self) -> Result<Option<ClipboardPayload>, InfraError> {
        Ok(Some(ClipboardPayload::Text(
            "during-write-window".to_owned(),
        )))
    }

    fn write_raw(&self, _payload: &ClipboardPayload) -> Result<(), InfraError> {
        Ok(())
    }

    fn read_files_raw(&self) -> Result<Vec<PathBuf>, InfraError> {
        Ok(self.files.clone())
    }

    fn is_virtual_clipboard_origin(&self) -> bool {
        system_clipboard_has_virtual_origin_marker()
    }
}

#[tokio::test]
async fn write_guard_makes_clipboard_poll_skip_without_reading_payload_or_files() {
    let backend = Arc::new(GuardAwareClipboardBackend {
        files: vec![PathBuf::from("/tmp/guard-window-file.txt")],
    });
    let port = SystemClipboardPort::with_backend(backend);

    let guard = VirtualClipboardWriteGuard::enter();
    assert!(system_clipboard_has_virtual_origin_marker());
    assert!(
        port.poll_changed_files()
            .expect("poll files in guard")
            .is_none()
    );
    assert!(
        port.poll_changed()
            .await
            .expect("poll text in guard")
            .is_none()
    );
    drop(guard);
}

/// macOS 数组读取接口源码契约：不得退回 64 KiB 固定缓冲或 `\n` 拼接，不得 hop 主线程或调用
/// `readObjectsForClasses:` 触发第三方文件承诺。
#[test]
fn mac_pasteboard_array_reader_contract_avoids_fixed_buffer_and_main_hop() {
    let objc = include_str!("../src/platform/mac_pasteboard_promise.m").replace("\r\n", "\n");
    let reader = objc
        .split_once("int32_t nndesk_mac_pb_read_file_urls(")
        .expect("nndesk_mac_pb_read_file_urls definition")
        .1;
    let body = reader
        .split_once("void nndesk_mac_pb_free_file_urls(")
        .map(|(body, _)| body)
        .unwrap_or(reader);
    assert!(body.contains("kNNDeskOriginType"));
    assert!(body.contains("kNNDeskLegacyOriginType"));
    assert!(body.contains("NSPasteboardTypeFileURL"));
    assert!(body.contains("URLByResolvingAliasFileAtURL:"));
    assert!(body.contains("NSURLFileResourceTypeSymbolicLink"));
    assert!(body.contains("NSURLUbiquitousItemDownloadingStatusCurrent"));
    assert!(objc.contains("void nndesk_mac_pb_free_file_urls("));
    assert!(objc.contains("\"Apple files promise pasteboard type\""));
    for forbidden in [
        "nndesk_mac_pb_run_on_main",
        "readObjectsForClasses:",
        "dispatch_sync",
        "out_buf",
        "out_cap",
        "64 * 1024",
    ] {
        assert!(
            !body.contains(forbidden),
            "macOS 数组文件读取实现不得包含 {forbidden}"
        );
    }
}

/// macOS TCC 受保护目录（桌面/文稿/下载/网络卷/外接卷）的用途说明必须存在于 Info.plist，
/// 否则应用访问对应文件夹时会被系统直接拒绝且不会弹出授权提示。
#[test]
fn macos_info_plist_declares_file_provider_usage_descriptions() {
    let plist = include_str!("../../../resources/macos/Info.plist");
    for key in [
        "NSDesktopFolderUsageDescription",
        "NSDocumentsFolderUsageDescription",
        "NSDownloadsFolderUsageDescription",
        "NSNetworkVolumesUsageDescription",
        "NSRemovableVolumesUsageDescription",
    ] {
        assert!(
            plist.contains(&format!("<key>{key}</key>")),
            "Info.plist 缺少 TCC 文件夹权限说明 {key}"
        );
    }
}

/// 读取失败后端：读取文件列表返回错误后，轮询游标必须保持原位，下一拍故障恢复后自动重试成功。
struct FlakyReadBackend {
    sequence: AtomicU64,
    fail: AtomicBool,
    files: Mutex<Vec<PathBuf>>,
}

impl ClipboardBackend for FlakyReadBackend {
    fn read_raw(&self) -> Result<Option<ClipboardPayload>, InfraError> {
        Ok(None)
    }

    fn write_raw(&self, _payload: &ClipboardPayload) -> Result<(), InfraError> {
        Ok(())
    }

    fn change_sequence(&self) -> Option<u64> {
        Some(self.sequence.load(Ordering::SeqCst))
    }

    fn read_files_raw(&self) -> Result<Vec<PathBuf>, InfraError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(InfraError::Clipboard {
                reason: "模拟 macOS 剪贴板读取失败".to_owned(),
            });
        }
        Ok(self.files.lock().expect("flaky files lock").clone())
    }
}

#[test]
fn read_failure_does_not_advance_files_cursor_and_retries_after_recovery() {
    let backend = Arc::new(FlakyReadBackend {
        sequence: AtomicU64::new(1),
        fail: AtomicBool::new(false),
        files: Mutex::new(vec![PathBuf::from("/tmp/first.txt")]),
    });
    let port = SystemClipboardPort::with_backend(backend.clone());
    let mut cursor = None;

    let first = port
        .poll_changed_files_since(&mut cursor)
        .expect("首拍读取成功")
        .expect("首拍应输出文件");
    assert_eq!(first, vec![PathBuf::from("/tmp/first.txt")]);
    assert_eq!(cursor, Some(1));

    backend.sequence.store(2, Ordering::SeqCst);
    backend.fail.store(true, Ordering::SeqCst);
    assert!(port.poll_changed_files_since(&mut cursor).is_err());
    assert_eq!(cursor, Some(1), "读取失败不得推进轮询游标");

    *backend.files.lock().expect("flaky files lock") = vec![PathBuf::from("/tmp/second.txt")];
    backend.fail.store(false, Ordering::SeqCst);
    let retried = port
        .poll_changed_files_since(&mut cursor)
        .expect("故障恢复后重试成功")
        .expect("应输出新文件列表");
    assert_eq!(retried, vec![PathBuf::from("/tmp/second.txt")]);
    assert_eq!(cursor, Some(2));
}

#[cfg(target_os = "macos")]
#[test]
fn mac_pasteboard_reads_file_and_directory_urls_and_skips_own_marker_and_legacy_promise() {
    use nndesk_infrastructure::platform::{
        clipboard_files::read_system_clipboard_files,
        mac_pasteboard_promise::{
            mac_pasteboard_has_origin_marker, macos_pasteboard_test_set_file_urls,
            macos_pasteboard_test_set_legacy_promise_pasteboard, read_mac_pasteboard_file_urls,
        },
    };

    let dir = tempdir().expect("tempdir");
    let folder = dir.path().join("folder");
    fs::create_dir(&folder).expect("create folder");
    let file = dir.path().join("note.txt");
    fs::write(&file, b"clipboard-file").expect("write file");
    let symlink = dir.path().join("note-link.txt");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&file, &symlink).expect("create symlink");
    let icloud_placeholder = dir.path().join(".ghost.icloud");
    fs::write(&icloud_placeholder, b"placeholder").expect("write icloud placeholder");
    let missing = dir.path().join("missing.txt");

    macos_pasteboard_test_set_file_urls(
        &[
            folder.clone(),
            file.clone(),
            symlink,
            icloud_placeholder,
            missing,
        ],
        false,
        false,
    )
    .expect("write folder and file URLs");
    let read = read_mac_pasteboard_file_urls().expect("read file URLs");
    assert_eq!(read.len(), 2, "软链/iCloud 占位/缺失路径必须被跳过");
    let actual: Vec<PathBuf> = read
        .iter()
        .map(|p| fs::canonicalize(p).expect("canonicalize read path"))
        .collect();
    let expected: Vec<PathBuf> = [folder.clone(), file.clone()]
        .iter()
        .map(|p| fs::canonicalize(p).expect("canonicalize expected path"))
        .collect();
    assert_eq!(actual, expected);

    // 含自有来源标记：只读 UTI 探测命中，系统文件读取入口整批跳过并返回空。
    macos_pasteboard_test_set_file_urls(std::slice::from_ref(&file), false, true)
        .expect("write own origin marker");
    assert!(mac_pasteboard_has_origin_marker());
    assert!(
        read_system_clipboard_files()
            .expect("read marked")
            .is_empty()
    );
    assert!(
        read_mac_pasteboard_file_urls()
            .expect("read marked")
            .is_empty()
    );

    // 同批存在无法解析为文件 URL 的条目时，跳过该项但不影响有效文件 URL。
    macos_pasteboard_test_set_file_urls(std::slice::from_ref(&file), true, false)
        .expect("write invalid item + file URL");
    let filtered = read_mac_pasteboard_file_urls().expect("read mixed batch");
    assert_eq!(filtered.len(), 1);
    assert_eq!(
        fs::canonicalize(&filtered[0]).expect("canonicalize filtered path"),
        fs::canonicalize(&file).expect("canonicalize expected file")
    );

    // 只声明 legacy NSFilesPromisePboardType、无真实文件 URL 的旧式粘贴板应返回空列表而非报错。
    macos_pasteboard_test_set_legacy_promise_pasteboard().expect("write legacy promise pasteboard");
    assert!(
        read_mac_pasteboard_file_urls()
            .expect("read legacy promise pasteboard")
            .is_empty()
    );

    macos_pasteboard_test_set_file_urls(&[], false, false).expect("clear test pasteboard");
}

#[test]
fn mac_pasteboard_cancel_inflight_keeps_stage_until_cleanup_active() {
    let dir = tempdir().expect("tempdir");
    let stage_root = dir.path().join("mac-pb-stage");
    let cache = PasteboardPromiseStageCache::new(stage_root.clone());
    let blob_a = b"asset-bytes".to_vec();
    let blob_b = b"cancel-order".to_vec();
    let src = CountingMemorySource::new(vec![blob_a.clone(), blob_b.clone()]);
    let entries = sample_promise_tree_entries(blob_a.len(), blob_b.len());
    cache
        .install_offer(
            777,
            vec!["bundle".to_owned(), "readme.txt".to_owned()],
            entries,
            src,
        )
        .expect("install offer");
    let staged = cache.fulfill_offer(777).expect("fulfill");
    let offer_dir = staged[0].parent().expect("offer dir").to_path_buf();
    assert!(offer_dir.exists());

    cache.cancel_inflight();
    assert!(offer_dir.exists(), "取消在途拉流阶段不得提前删除暂存目录");
    assert!(matches!(
        cache.fulfill_offer(777),
        Err(VirtualFileError::Cancelled { .. })
    ));

    cache.cleanup_active();
    assert!(!offer_dir.exists(), "cleanup_active 后才删除暂存目录");
}

#[test]
fn mac_pasteboard_promise_cache_declares_transient_caches_repeat_paste_and_cleans_stage_on_exit() {
    let dir = tempdir().expect("tempdir");
    let stage_root = dir.path().join("mac-pb-stage");
    let cache = PasteboardPromiseStageCache::new(stage_root.clone());

    let declared = PasteboardPromiseStageCache::declared_pasteboard_types();
    assert!(declared.contains(&MAC_PASTEBOARD_FILE_URL_UTI));
    assert!(declared.contains(&MAC_PASTEBOARD_TRANSIENT_UTI));
    assert!(declared.contains(&MAC_PASTEBOARD_ORIGIN_UTI));
    assert!(
        declared
            .iter()
            .all(|pasteboard_type| is_valid_mac_pasteboard_uti_name(pasteboard_type)),
        "macOS NSPasteboard 声明的类型必须均为合法 UTI，避免 AppKit 拒绝写入及并发告警路径崩溃：{declared:?}"
    );

    cache.record_own_change_count(77);
    assert!(cache.should_suppress_change_count(77));
    assert!(!cache.should_suppress_change_count(78));
    assert!(is_own_virtual_clipboard_sequence(77));

    let blob_a = vec![0x41_u8; 90_000];
    let blob_b = b"readme-from-remote".to_vec();
    let src = CountingMemorySource::new(vec![blob_a.clone(), blob_b.clone()]);

    let entries = sample_promise_tree_entries(blob_a.len(), blob_b.len());
    let top_count = cache
        .install_offer(
            501,
            vec!["bundle".to_owned(), "readme.txt".to_owned()],
            entries,
            src.clone(),
        )
        .expect("install offer");
    assert_eq!(top_count, 2);

    let first_paths = cache.fulfill_offer(501).expect("first fulfill");
    assert_eq!(first_paths.len(), 2);
    assert!(first_paths[0].join("empty_folder").is_dir());
    assert_eq!(
        fs::read(first_paths[0].join("sub/asset.bin")).expect("read asset"),
        blob_a
    );
    assert_eq!(fs::read(&first_paths[1]).expect("read readme"), blob_b);
    let calls_after_first = src.read_calls.load(Ordering::Acquire);
    assert!(calls_after_first >= 3);

    // 同一 offer_id 二次粘贴：0 次网络重拉，直接命中缓存秒贴
    let second_paths = cache.fulfill_offer(501).expect("second cached fulfill");
    assert_eq!(second_paths, first_paths);
    assert_eq!(src.read_calls.load(Ordering::Acquire), calls_after_first);

    cache.cleanup_session_all();
    assert!(!stage_root.exists());
}

#[cfg(windows)]
mod win_dual_vtable_and_async_cancel_tests {
    use std::{
        ffi::c_void,
        mem::size_of,
        ptr,
        sync::Arc,
        time::{Duration, Instant},
    };

    use nndesk_infrastructure::platform::{
        virtual_file_source::VirtualFileDescriptor,
        win_virtual_file_drop::{
            HRESULT_E_ABORT_CODE, clipboard_format_virtual_origin,
            create_virtual_file_clipboard_data_object, create_virtual_file_data_object,
            create_virtual_file_stream_with_cancel,
        },
    };
    use windows::{
        Win32::{
            Foundation::{DV_E_LINDEX, E_ABORT, E_INVALIDARG, S_FALSE, S_OK, TRUE},
            Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL},
            System::{
                Com::{
                    DATADIR_GET, FORMATETC, IDataObject, IStream, STATFLAG_NONAME, STATSTG,
                    STREAM_SEEK_END, STREAM_SEEK_SET, TYMED_HGLOBAL, TYMED_ISTREAM,
                },
                DataExchange::RegisterClipboardFormatW,
                Memory::{GlobalLock, GlobalUnlock},
                Ole::ReleaseStgMedium,
            },
            UI::Shell::{
                CFSTR_FILECONTENTS, CFSTR_FILEDESCRIPTORW, FD_FILESIZE, FILEDESCRIPTORW,
                IDataObjectAsyncCapability,
            },
        },
        core::{HRESULT, IUnknown, Interface},
    };

    use crate::ole_async_support::{CountingMemorySource, GateBlockedSource, SendComAddr, fmt_etc};

    #[test]
    fn worker_com_security_accepts_absolute_sd_without_invalid_arg() {
        nndesk_infrastructure::platform::win_virtual_file_drop::validate_worker_com_absolute_security_descriptor()
            .expect("MakeAbsoluteSD 转换结果必须通过 IsValidSecurityDescriptor 校验");
        let _guard = nndesk_infrastructure::platform::configure_service_worker_com_security()
            .expect("CoInitializeSecurity 应接受经 MakeAbsoluteSD 转换后的绝对安全描述符");
    }

    #[test]
    fn dual_vtable_com_enforces_offset_minus_one_iunknown_identity_and_cross_thread_refcount() {
        let src = CountingMemorySource::new(vec![b"hello-com".to_vec()]);
        let data_obj = create_virtual_file_data_object(
            vec![VirtualFileDescriptor::new("com.txt", 9).expect("desc")],
            src.clone(),
        )
        .expect("create dual-vtable IDataObject");
        assert_eq!(Arc::strong_count(&src), 2);

        let async_cap: IDataObjectAsyncCapability =
            data_obj.cast().expect("QI IDataObjectAsyncCapability");
        assert_eq!(
            async_cap.as_raw() as usize,
            (data_obj.as_raw() as usize) + size_of::<usize>(),
            "第二虚表槽位必须精确位于根指针 +1 指针宽度（对应 windows-core OFFSET = -1）"
        );

        let roundtrip_data_obj: IDataObject = async_cap
            .cast()
            .expect("QI back from IDataObjectAsyncCapability to IDataObject");
        assert_eq!(roundtrip_data_obj.as_raw(), data_obj.as_raw());

        // COM Identity 铁律：双虚表槽位 QueryInterface(IID_IUnknown) 必须返回完全相同的根地址
        let unk_from_data: IUnknown = data_obj.cast().expect("QI IUnknown from slot 0");
        let unk_from_async: IUnknown = async_cap.cast().expect("QI IUnknown from slot 1");
        assert_eq!(unk_from_data.as_raw(), unk_from_async.as_raw());
        assert_eq!(unk_from_data.as_raw(), data_obj.as_raw());

        // SAFETY: 调用本地构造的合法双虚表 COM 对象方法。
        unsafe {
            assert_eq!(async_cap.GetAsyncMode().expect("GetAsyncMode"), TRUE);
            assert!(!async_cap.InOperation().expect("InOperation init").as_bool());
            async_cap.StartOperation(None).expect("StartOperation");
            assert_eq!(async_cap.InOperation().expect("InOperation active"), TRUE);
            async_cap.EndOperation(S_OK, None, 0).expect("EndOperation");
            assert!(!async_cap.InOperation().expect("InOperation end").as_bool());
        }

        let mut handles = Vec::new();
        for i in 0..8usize {
            let data_addr =
                SendComAddr(std::mem::ManuallyDrop::new(data_obj.clone()).as_raw() as usize);
            let async_addr =
                SendComAddr(std::mem::ManuallyDrop::new(async_cap.clone()).as_raw() as usize);
            handles.push(std::thread::spawn(move || {
                // SAFETY: 主线程已通过 `.clone()` 预递增原子引用计数，交本工作线程配对释放。
                let thread_data = unsafe { IDataObject::from_raw(data_addr.0 as *mut c_void) };
                let thread_async =
                    unsafe { IDataObjectAsyncCapability::from_raw(async_addr.0 as *mut c_void) };
                for _ in 0..32 {
                    let u1: IUnknown = thread_data.cast().expect("worker QI unk 1");
                    let u2: IUnknown = thread_async.cast().expect("worker QI unk 2");
                    assert_eq!(u1.as_raw(), u2.as_raw());
                    if i % 2 == 0 {
                        // SAFETY: 跨线程只读查询 `GetAsyncMode`。
                        assert_eq!(unsafe { thread_async.GetAsyncMode().unwrap() }, TRUE);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("worker thread join");
        }

        drop(unk_from_async);
        drop(unk_from_data);
        drop(roundtrip_data_obj);
        drop(async_cap);
        drop(data_obj);

        assert_eq!(
            Arc::strong_count(&src),
            1,
            "双虚表 COM 对象引用计数归零后必须精确析构一次，零内存泄漏"
        );
    }

    #[test]
    fn empty_directory_descriptor_origin_marker_and_istream_seek_end_size_probe_work() {
        let content = b"fn main() { println!(\"nndesk\"); }".to_vec();
        let src = CountingMemorySource::new(vec![Vec::new(), Vec::new(), content.clone()]);
        let obj = create_virtual_file_clipboard_data_object(
            vec![
                VirtualFileDescriptor::new_directory("project/empty_dir").expect("empty dir"),
                VirtualFileDescriptor::new_directory("project/src").expect("src dir"),
                VirtualFileDescriptor::new_relative_file(
                    "project/src/main.rs",
                    content.len() as u64,
                )
                .expect("main.rs"),
            ],
            src,
        )
        .expect("clipboard data object");

        // SAFETY: 验证剪贴板模式 `EnumFormatEtc` 暴露 4 种格式（含 Preferred DropEffect 与 NNDeskVirtualClipboardOrigin）及空目录属性。
        unsafe {
            let cf_desc = RegisterClipboardFormatW(CFSTR_FILEDESCRIPTORW) as u16;
            let cf_cont = RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16;
            let cf_drop_effect =
                RegisterClipboardFormatW(windows::Win32::UI::Shell::CFSTR_PREFERREDDROPEFFECT)
                    as u16;
            let cf_orig = clipboard_format_virtual_origin().expect("cf_orig");

            let mut canonical_out = FORMATETC::default();
            assert_eq!(
                obj.GetCanonicalFormatEtc(ptr::null(), &mut canonical_out),
                E_INVALIDARG
            );
            let enumerator = obj.EnumFormatEtc(DATADIR_GET.0 as u32).expect("enum");
            let (mut fmts, mut fetched) = ([FORMATETC::default(); 5], 0u32);
            assert_eq!(enumerator.Next(&mut fmts, Some(&mut fetched)), S_FALSE);
            assert_eq!(
                (
                    fetched,
                    fmts[0].cfFormat,
                    fmts[1].cfFormat,
                    fmts[2].cfFormat,
                    fmts[3].cfFormat
                ),
                (4, cf_desc, cf_cont, cf_drop_effect, cf_orig)
            );

            let mut effect_med = obj
                .GetData(&fmt_etc(cf_drop_effect, -1, TYMED_HGLOBAL.0))
                .expect("GetData preferred drop effect");
            let effect_ptr = GlobalLock(effect_med.u.hGlobal).cast::<u32>();
            assert_eq!(
                ptr::read_unaligned(effect_ptr),
                windows::Win32::System::Ole::DROPEFFECT_COPY.0
            );
            let _ = GlobalUnlock(effect_med.u.hGlobal);
            ReleaseStgMedium(&mut effect_med);

            let mut orig_med = obj
                .GetData(&fmt_etc(cf_orig, -1, TYMED_HGLOBAL.0))
                .expect("GetData origin");
            let orig_ptr = GlobalLock(orig_med.u.hGlobal).cast::<u8>();
            assert_eq!(std::slice::from_raw_parts(orig_ptr, 8), b"NNDKVCLP");
            let _ = GlobalUnlock(orig_med.u.hGlobal);
            ReleaseStgMedium(&mut orig_med);

            let mut desc_med = obj
                .GetData(&fmt_etc(cf_desc, -1, TYMED_HGLOBAL.0))
                .expect("GetData descriptors");
            let raw = GlobalLock(desc_med.u.hGlobal).cast::<u8>();
            assert_eq!(ptr::read_unaligned(raw.cast::<u32>()), 3);
            let step = size_of::<FILEDESCRIPTORW>();
            let fd_empty = ptr::read_unaligned(raw.add(4).cast::<FILEDESCRIPTORW>());
            let fd_file = ptr::read_unaligned(raw.add(4 + 2 * step).cast::<FILEDESCRIPTORW>());
            let _ = GlobalUnlock(desc_med.u.hGlobal);

            let empty_attrs = fd_empty.dwFileAttributes;
            let empty_flags = fd_empty.dwFlags;
            let file_attrs = fd_file.dwFileAttributes;
            let file_flags = fd_file.dwFlags;
            assert_eq!(empty_attrs, FILE_ATTRIBUTE_DIRECTORY.0);
            assert_eq!(empty_flags & (FD_FILESIZE.0 as u32), 0);
            assert_eq!(file_attrs, FILE_ATTRIBUTE_NORMAL.0);
            assert_ne!(file_flags & (FD_FILESIZE.0 as u32), 0);
            let read_name = |fd: FILEDESCRIPTORW| {
                let raw_name = fd.cFileName;
                let end = raw_name.iter().position(|&c| c == 0).unwrap();
                String::from_utf16(&raw_name[..end]).unwrap()
            };
            assert_eq!(read_name(fd_empty), "project\\empty_dir");
            assert_eq!(read_name(fd_file), "project\\src\\main.rs");
            ReleaseStgMedium(&mut desc_med);

            let dir_err_code = match obj.GetData(&fmt_etc(cf_cont, 0, TYMED_ISTREAM.0)) {
                Err(err) => err.code(),
                Ok(_) => panic!("目录索引不得返回文件流 STGMEDIUM"),
            };
            assert_eq!(dir_err_code, DV_E_LINDEX);

            let mut file_med = obj
                .GetData(&fmt_etc(cf_cont, 2, TYMED_ISTREAM.0))
                .expect("GetData file stream");
            let stream = file_med.u.pstm.as_ref().expect("pstm").clone();
            let (mut end_pos, mut start_pos) = (0u64, 999u64);
            stream
                .Seek(0, STREAM_SEEK_END, Some(&mut end_pos))
                .expect("Seek END");
            stream
                .Seek(0, STREAM_SEEK_SET, Some(&mut start_pos))
                .expect("Seek SET 0");
            assert_eq!((end_pos, start_pos), (content.len() as u64, 0));

            let (mut buf, mut got) = (vec![0u8; content.len()], 0u32);
            assert_eq!(
                stream.Read(
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len() as u32,
                    Some(&mut got)
                ),
                S_OK
            );
            assert_eq!(&buf[..got as usize], content.as_slice());
            drop(stream);
            ReleaseStgMedium(&mut file_med);
        }
    }

    #[test]
    fn blocked_istream_read_wakes_in_0ms_via_decoupled_cancel_signal_and_async_end_operation() {
        let (src_a, entered_a) = GateBlockedSource::new();
        let (stream_a, cancel_a) = create_virtual_file_stream_with_cancel(
            0,
            VirtualFileDescriptor::new("stalled_a.iso", 1024 * 1024).expect("desc"),
            src_a,
        );
        let stream_for_stat = stream_a.clone();
        let addr_a = SendComAddr(std::mem::ManuallyDrop::new(stream_a).as_raw() as usize);

        let reader_a = std::thread::spawn(move || {
            // SAFETY: 转移后的 `IStream` 在后台工作线程执行阻塞 `Read`。
            let s = unsafe { IStream::from_raw(addr_a.0 as *mut c_void) };
            let (mut buf, mut got) = ([0u8; 4096], 99u32);
            let hr = unsafe { s.Read(buf.as_mut_ptr().cast::<c_void>(), 4096, Some(&mut got)) };
            (hr, got)
        });

        entered_a
            .recv_timeout(Duration::from_secs(2))
            .expect("worker entered blocking read_chunk");

        let t_stat = Instant::now();
        let mut st = STATSTG::default();
        // SAFETY: `Stat` 仅访问不可变描述符字段，零锁返回。
        unsafe {
            stream_for_stat
                .Stat(&mut st, STATFLAG_NONAME)
                .expect("lock-free Stat during blocked Read");
        }
        assert_eq!(st.cbSize, 1024 * 1024);
        assert!(t_stat.elapsed() < Duration::from_millis(100));
        drop(stream_for_stat);

        let t_cancel = Instant::now();
        cancel_a.trigger();
        let (hr_a, got_a) = reader_a.join().expect("reader_a join");
        assert_eq!((hr_a, got_a), (HRESULT(HRESULT_E_ABORT_CODE), 0));
        assert!(t_cancel.elapsed() < Duration::from_millis(200));

        let (src_b, entered_b) = GateBlockedSource::new();
        let obj_b = create_virtual_file_data_object(
            vec![VirtualFileDescriptor::new("stalled_b.iso", 2 * 1024 * 1024).expect("desc")],
            src_b,
        )
        .expect("obj_b");
        let async_cap_b: IDataObjectAsyncCapability = obj_b.cast().expect("async_cap_b");

        // SAFETY: 获取文件 0 的 `IStream` 并在模拟 Explorer 后台工作线程发起阻塞 `Read`。
        let stream_b = unsafe {
            let cf_cont = RegisterClipboardFormatW(CFSTR_FILECONTENTS) as u16;
            async_cap_b.StartOperation(None).expect("StartOperation");
            let mut med = obj_b
                .GetData(&fmt_etc(cf_cont, 0, TYMED_ISTREAM.0))
                .expect("GetData stream_b");
            let s = med.u.pstm.as_ref().expect("pstm").clone();
            ReleaseStgMedium(&mut med);
            s
        };
        let addr_b = SendComAddr(std::mem::ManuallyDrop::new(stream_b).as_raw() as usize);
        let reader_b = std::thread::spawn(move || {
            // SAFETY: 工作线程持有独立 COM 引用读取 `IStream`。
            let s = unsafe { IStream::from_raw(addr_b.0 as *mut c_void) };
            let (mut buf, mut got) = ([0u8; 4096], 0u32);
            unsafe { s.Read(buf.as_mut_ptr().cast::<c_void>(), 4096, Some(&mut got)) }
        });

        entered_b
            .recv_timeout(Duration::from_secs(2))
            .expect("worker B entered blocking read_chunk");

        let t_end_op = Instant::now();
        // SAFETY: 模拟 Explorer 点击“取消”回调 `EndOperation(E_ABORT)`。
        unsafe {
            async_cap_b
                .EndOperation(E_ABORT, None, 0)
                .expect("EndOperation(E_ABORT)");
        }
        assert_eq!(
            reader_b.join().expect("reader_b join"),
            HRESULT(HRESULT_E_ABORT_CODE)
        );
        assert!(t_end_op.elapsed() < Duration::from_millis(200));
    }
}
