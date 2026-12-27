//! Windows WASAPI COM 套间归属与跨短生命周期线程音频枚举回归测试。
//!
//! @author kongweiguang
#![cfg(all(feature = "desktop", windows))]

use nndesk_media::{
    audio::{
        enumerate_audio_input_devices, enumerate_audio_output_devices, has_audio_capture_endpoint,
        has_audio_playback_endpoint,
    },
    software_only_codec_probe_report,
};

/// 回归：cpal 进程级 WASAPI 枚举器必须由常驻 STA 线程持有；
/// 逐个创建并立即退出短生命周期线程反复枚举端点与查询能力报告时，
/// 不得因首个创建线程退出触发 `CoUninitialize` 而在后续线程引发 `0xC0000005`。
#[test]
fn wasapi_enumeration_survives_short_lived_thread_exit() {
    for round in 0..6 {
        let (outputs, inputs, capture, playback, host_caps, viewer_caps) =
            std::thread::Builder::new()
                .name(format!("nndesk-wasapi-probe-{round}"))
                .spawn(|| {
                    let outputs = enumerate_audio_output_devices();
                    let inputs = enumerate_audio_input_devices();
                    let capture = has_audio_capture_endpoint();
                    let playback = has_audio_playback_endpoint();
                    let report = software_only_codec_probe_report();
                    let host_caps = report.host_capabilities();
                    let viewer_caps = report.viewer_capabilities();
                    (outputs, inputs, capture, playback, host_caps, viewer_caps)
                })
                .expect("派生短生命周期音频探测线程")
                .join()
                .expect("短生命周期线程音频枚举不得触发原生访问违例");

        assert_eq!(host_caps.supports_opus_audio, capture);
        assert_eq!(viewer_caps.supports_opus_audio, playback);
        assert!(
            outputs
                .iter()
                .all(|dev| !dev.id.is_empty() && !dev.name.is_empty())
        );
        assert!(
            inputs
                .iter()
                .all(|dev| !dev.id.is_empty() && !dev.name.is_empty())
        );
    }
}
