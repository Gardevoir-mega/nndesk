//! Windows WASAPI COM 套间归属与短生命周期线程音频探测回归测试。
//!
//! @author kongweiguang

#![cfg(feature = "desktop")]

use std::{fs, path::Path};

/// 架构契约：生产音频源码只能在 `cpal_executor.rs` 的常驻执行线程内调用 `cpal::default_host()`，
/// 防止未来新增调用点绕过 COM 套间归属边界在业务/测试线程初始化 cpal 全局状态。
#[test]
fn production_audio_sources_route_cpal_host_access_through_executor() {
    let audio_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/audio");
    let entries = fs::read_dir(&audio_dir).expect("读取 audio 源码目录");
    let mut offenders = Vec::new();

    for entry in entries {
        let entry = entry.expect("读取 audio 源码条目");
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        if file_name == "cpal_executor.rs" {
            continue;
        }
        let source = fs::read_to_string(&path).expect("读取 audio 源码文件");
        for (index, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if code.contains("cpal::default_host()") {
                offenders.push(format!("{file_name}:{}", index + 1));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "发现绕过 cpal COM 执行器的 cpal::default_host() 调用：{}",
        offenders.join(", ")
    );
}

/// 回归：逐个创建并立即退出的短生命周期线程反复执行设备枚举与端点探测，
/// 不得因为创建线程退出触发 cpal 线程局部 `CoUninitialize` 而在后续线程访问失效 COM 对象。
#[cfg(windows)]
#[test]
fn wasapi_audio_probes_survive_short_lived_threads() {
    use std::thread;

    use nndesk_media::{
        audio::{
            devices::{resolve_input_device, resolve_output_device},
            enumerate_audio_input_devices, enumerate_audio_output_devices,
            has_audio_capture_endpoint, has_audio_playback_endpoint,
        },
        software_only_codec_probe_report,
    };

    for round in 0..6 {
        let (
            outputs,
            inputs,
            capture,
            playback,
            host_caps,
            viewer_caps,
            missing_output_err,
            missing_input_err,
        ) = thread::Builder::new()
            .name(format!("nndesk-wasapi-probe-{round}"))
            .spawn(|| {
                let outputs = enumerate_audio_output_devices();
                let inputs = enumerate_audio_input_devices();
                let capture = has_audio_capture_endpoint();
                let playback = has_audio_playback_endpoint();
                let report = software_only_codec_probe_report();
                let host_caps = report.host_capabilities();
                let viewer_caps = report.viewer_capabilities();
                // 空选择器与不存在的选择器都必须走错误返回路径而不是触发 cpal 内部 panic。
                let _ = resolve_output_device(None);
                let _ = resolve_input_device(None);
                let missing_output_err =
                    resolve_output_device(Some("__nonexistent_output_endpoint__")).is_err();
                let missing_input_err =
                    resolve_input_device(Some("__nonexistent_input_endpoint__")).is_err();
                (
                    outputs,
                    inputs,
                    capture,
                    playback,
                    host_caps,
                    viewer_caps,
                    missing_output_err,
                    missing_input_err,
                )
            })
            .expect("派生短生命周期音频探测线程")
            .join()
            .expect("短生命周期线程音频探测不得触发原生访问违例或 panic");

        assert_eq!(host_caps.supports_opus_audio, capture);
        assert_eq!(viewer_caps.supports_opus_audio, playback);

        assert!(missing_output_err, "不存在的输出设备选择器必须返回错误");
        assert!(missing_input_err, "不存在的输入设备选择器必须返回错误");
        assert!(
            outputs
                .iter()
                .all(|device| !device.id.is_empty() && !device.name.is_empty()),
            "输出设备摘要不得含空 ID 或空名称"
        );
        assert!(
            inputs
                .iter()
                .all(|device| !device.id.is_empty() && !device.name.is_empty()),
            "输入设备摘要不得含空 ID 或空名称"
        );
        // 存在可采集的系统环回输出端点时，必须同时具备播放输出端点。
        assert!(
            !capture || playback,
            "存在系统环回采集端点时必须同时具备播放输出端点"
        );
    }
}
