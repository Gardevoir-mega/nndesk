//! release.yml 中 macOS 签名 P12 校验的跨 OpenSSL 实现回归测试。
//!
//! @author kongweiguang

#[cfg(unix)]
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
};

const RELEASE_WORKFLOW: &str = include_str!("../../../.github/workflows/release.yml");

fn normalized(script: &str) -> String {
    script.replace("\r\n", "\n")
}

/// 锁定 release.yml 的 P12 校验优先系统 /usr/bin/openssl，并具备跨 LibreSSL/OpenSSL 3/4 的 provider 回退。
#[test]
fn release_workflow_p12_validation_prefers_system_openssl_and_has_provider_fallbacks() {
    let workflow = normalized(RELEASE_WORKFLOW);
    let validation = workflow
        .split_once("- name: Validate macOS signing secrets and P12 Base64")
        .expect("P12 校验步骤")
        .1
        .split_once("- name: Import macOS signing certificate into temporary keychain")
        .expect("P12 校验步骤结束位置")
        .0;
    for required in [
        "MACOS_SIGNING_P12_OPENSSL_BIN",
        "elif [[ -x /usr/bin/openssl ]]; then",
        "P12_OPENSSL=\"/usr/bin/openssl\"",
        "P12_OPENSSL=\"$(command -v openssl)\"",
        "try_pkcs12 \"default\"",
        "try_pkcs12 \"-legacy\" -legacy",
        "try_pkcs12 \"-provider default -provider legacy\" -provider default -provider legacy",
        "try_pkcs12 \"-provider legacy -provider default\" -provider legacy -provider default",
        "PKCS#12 validation failed after ${P12_ATTEMPT_COUNT} attempts",
        "Per-attempt failures:",
        "-noout",
        "if [[ \"$P12_VALIDATED\" -ne 1 ]]; then",
    ] {
        assert!(
            validation.contains(required),
            "release.yml P12 校验缺少必要兼容/失败处理: {required}"
        );
    }
    assert!(
        !validation.contains("-nomacver"),
        "P12 校验不得跳过 MAC 验证，否则坏文件或错误密码会被误判为通过"
    );
}

/// 从 release.yml 提取 P12 校验步骤的内联 Bash，确保回归测试执行的是实际发布逻辑。
#[cfg(unix)]
fn extract_p12_validation_script() -> String {
    let workflow = normalized(RELEASE_WORKFLOW);
    let after_name = workflow
        .split_once("- name: Validate macOS signing secrets and P12 Base64")
        .expect("定位 P12 校验步骤")
        .1;
    let after_run = after_name
        .split_once("        run: |\n")
        .expect("定位 P12 校验步骤的 run 块")
        .1;
    let mut lines = Vec::new();
    for line in after_run.lines() {
        if line.trim().is_empty() {
            lines.push(String::new());
            continue;
        }
        if let Some(stripped) = line.strip_prefix("          ") {
            lines.push(stripped.to_string());
        } else {
            break;
        }
    }
    while matches!(lines.last(), Some(line) if line.is_empty()) {
        lines.pop();
    }
    format!("{}\n", lines.join("\n"))
}

/// 实际执行 release.yml 的 P12 校验脚本，支持覆盖待测 OpenSSL 二进制以模拟不同实现。
#[cfg(unix)]
fn run_p12_validation_script(
    script: &str,
    workdir: &Path,
    base64: &str,
    password: &str,
    openssl_bin: Option<&Path>,
    extra_env: &[(&str, &str)],
) -> Output {
    let script_path = workdir.join("validate-p12-inline.sh");
    fs::write(&script_path, script).expect("写入提取的 P12 校验脚本");
    let runner_temp = workdir.join("runner-temp");
    fs::create_dir_all(&runner_temp).expect("创建 RUNNER_TEMP");
    let mut command = Command::new("bash");
    command
        .arg(&script_path)
        .current_dir(workdir)
        .env("RUNNER_TEMP", &runner_temp)
        .env("MACOS_SIGNING_P12_BASE64", base64)
        .env("MACOS_SIGNING_P12_PASSWORD", password)
        .env_remove("MACOS_SIGNING_P12_OPENSSL_BIN")
        .env_remove("OPENSSL_CONF")
        .env_remove("OPENSSL_MODULES");
    if let Some(bin) = openssl_bin {
        command.env("MACOS_SIGNING_P12_OPENSSL_BIN", bin);
    }
    for (key, value) in extra_env {
        command.env(key, value);
    }
    command.output().expect("运行提取的 P12 校验脚本")
}

/// 用项目自身生成脚本产出测试证书，避免依赖工作区中的真实敏感产物。
#[cfg(unix)]
fn generate_test_signing_certificate(root: &Path, workdir: &Path) -> (String, String) {
    let out_dir = workdir.join("generated-cert");
    let generated = Command::new("bash")
        .arg(root.join("scripts/generate-macos-signing-cert.sh"))
        .arg("--out-dir")
        .arg(&out_dir)
        .current_dir(workdir)
        .output()
        .expect("运行证书生成脚本");
    assert!(
        generated.status.success(),
        "测试证书生成失败: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let base64 = fs::read_to_string(out_dir.join("p12-base64.txt"))
        .expect("读取 p12-base64.txt")
        .trim()
        .to_string();
    let password = fs::read_to_string(out_dir.join("p12-password.txt"))
        .expect("读取 p12-password.txt")
        .trim()
        .to_string();
    (base64, password)
}

/// 发现本机可用的 LibreSSL、OpenSSL 3 与 OpenSSL 4，供跨实现真实解析回归使用。
#[cfg(unix)]
fn discover_openssl_variants() -> Vec<(String, PathBuf)> {
    let mut candidates = vec![
        PathBuf::from("/usr/bin/openssl"),
        PathBuf::from("/opt/homebrew/opt/openssl@3/bin/openssl"),
        PathBuf::from("/opt/homebrew/opt/openssl@4/bin/openssl"),
        PathBuf::from("/opt/homebrew/bin/openssl"),
        PathBuf::from("/usr/local/opt/openssl@3/bin/openssl"),
        PathBuf::from("/usr/local/opt/openssl@4/bin/openssl"),
        PathBuf::from("/usr/local/bin/openssl"),
    ];
    for base in [
        "/opt/homebrew/Cellar/openssl@3",
        "/opt/homebrew/Cellar/openssl@4",
        "/usr/local/Cellar/openssl@3",
        "/usr/local/Cellar/openssl@4",
    ] {
        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                candidates.push(entry.path().join("bin/openssl"));
            }
        }
    }
    let mut variants = BTreeMap::new();
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let Ok(output) = Command::new(&candidate).arg("version").output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let version = String::from_utf8_lossy(&output.stdout);
        let label = if version.contains("LibreSSL") {
            "LibreSSL"
        } else if version.contains("OpenSSL 3.") {
            "OpenSSL 3"
        } else if version.contains("OpenSSL 4.") {
            "OpenSSL 4"
        } else {
            continue;
        };
        variants.entry(label.to_string()).or_insert(candidate);
    }
    variants.into_iter().collect()
}

/// 生成一个必须依赖 legacy provider 的临时 P12（RC2 证书加密 + 3DES 私钥加密 + SHA-1 MAC）。
#[cfg(unix)]
fn create_legacy_provider_p12(openssl_bin: &Path, dir: &Path) -> Option<(String, String)> {
    fs::create_dir_all(dir).ok()?;
    let key = dir.join("probe.key.pem");
    let cert = dir.join("probe.cert.pem");
    let p12 = dir.join("legacy-probe.p12");
    let request = Command::new(openssl_bin)
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout"])
        .arg(&key)
        .arg("-out")
        .arg(&cert)
        .args([
            "-days",
            "36500",
            "-subj",
            "/CN=nndesk-legacy-provider-probe",
        ])
        .output()
        .ok()?;
    if !request.status.success() {
        return None;
    }
    let password = "legacy-provider-probe-password";
    let export = Command::new(openssl_bin)
        .args(["pkcs12", "-export", "-legacy", "-inkey"])
        .arg(&key)
        .arg("-in")
        .arg(&cert)
        .arg("-out")
        .arg(&p12)
        .args([
            "-certpbe",
            "PBE-SHA1-RC2-40",
            "-keypbe",
            "PBE-SHA1-3DES",
            "-macalg",
            "sha1",
            "-passout",
            "env:P12_PASSWORD",
        ])
        .env("P12_PASSWORD", password)
        .output()
        .ok()?;
    if !export.status.success() {
        return None;
    }
    let encoded = Command::new(openssl_bin)
        .args(["base64", "-A", "-in"])
        .arg(&p12)
        .output()
        .ok()?;
    if !encoded.status.success() {
        return None;
    }
    Some((
        String::from_utf8_lossy(&encoded.stdout).trim().to_string(),
        password.to_string(),
    ))
}

/// release.yml 的 P12 校验步骤需真实解析有效证书，拒绝错误密码/损坏文件，并适配本机 LibreSSL/OpenSSL 3/4。
#[cfg(unix)]
#[test]
fn release_workflow_p12_validation_accepts_real_p12_and_rejects_bad_inputs() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let temp = tempfile::tempdir().expect("tempdir");
    let script = extract_p12_validation_script();
    let (base64, password) = generate_test_signing_certificate(&root, temp.path());

    let valid = run_p12_validation_script(&script, temp.path(), &base64, &password, None, &[]);
    let valid_stdout = String::from_utf8_lossy(&valid.stdout);
    assert!(
        valid.status.success(),
        "有效 P12 必须通过 release.yml 校验: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert!(valid_stdout.contains("PKCS#12 Base64 is valid"));
    if Path::new("/usr/bin/openssl").is_file() {
        assert!(
            valid_stdout.contains("(/usr/bin/openssl)"),
            "默认应优先使用系统 /usr/bin/openssl: {valid_stdout}"
        );
    }

    let wrong_password = run_p12_validation_script(
        &script,
        temp.path(),
        &base64,
        "wrong-password-for-regression",
        None,
        &[],
    );
    assert!(!wrong_password.status.success(), "错误密码不得通过校验");
    let wrong_stderr = String::from_utf8_lossy(&wrong_password.stderr);
    assert!(
        wrong_stderr.contains("PKCS#12 validation failed after 4 attempts"),
        "错误密码应报告回退耗尽及尝试次数: {wrong_stderr}"
    );
    assert!(
        wrong_stderr.to_lowercase().contains("invalid password"),
        "错误密码应保留清晰的底层失败原因: {wrong_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&wrong_password.stdout).contains("Verified"),
        "错误密码不得输出成功信息"
    );

    let corrupt = run_p12_validation_script(
        &script,
        temp.path(),
        "bm90LWEtcGtjeC0xMg==",
        &password,
        None,
        &[],
    );
    assert!(!corrupt.status.success(), "损坏 P12 不得通过校验");
    let corrupt_stderr = String::from_utf8_lossy(&corrupt.stderr);
    assert!(
        corrupt_stderr.contains("PKCS#12 validation failed after 4 attempts"),
        "损坏 P12 应报告失败原因: {corrupt_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&corrupt.stdout).contains("Verified"),
        "损坏 P12 不得输出成功信息"
    );

    let invalid_base64 = run_p12_validation_script(
        &script,
        temp.path(),
        "not valid base64",
        &password,
        None,
        &[],
    );
    assert!(!invalid_base64.status.success(), "非法 Base64 不得通过");
    assert!(
        String::from_utf8_lossy(&invalid_base64.stderr).contains("Base64"),
        "非法 Base64 应给出明确错误"
    );

    let variants = discover_openssl_variants();
    assert!(!variants.is_empty(), "至少应发现一个可用的 OpenSSL 实现");
    for (label, binary) in &variants {
        let outcome = run_p12_validation_script(
            &script,
            temp.path(),
            &base64,
            &password,
            Some(binary.as_path()),
            &[],
        );
        assert!(
            outcome.status.success(),
            "{label} ({}) 解析有效 PBE-SHA1-3DES/SHA-1 P12 失败: {}",
            binary.display(),
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert!(
            String::from_utf8_lossy(&outcome.stdout).contains("using default"),
            "{label} 默认即可解析目标 P12"
        );
    }

    if let Some((label, binary)) = variants
        .iter()
        .find(|(label, _)| label.as_str() == "OpenSSL 3" || label.as_str() == "OpenSSL 4")
    {
        let probe_dir = temp.path().join("legacy-provider-probe");
        if let Some((legacy_base64, legacy_password)) =
            create_legacy_provider_p12(binary, &probe_dir)
        {
            let config = probe_dir.join("openssl.cnf");
            fs::write(
                &config,
                concat!(
                    "openssl_conf = openssl_init\n",
                    "[openssl_init]\n",
                    "providers = provider_sect\n",
                    "[provider_sect]\n",
                    "default = default_sect\n",
                    "legacy = legacy_sect\n",
                    "[default_sect]\n",
                    "activate = 1\n",
                    "[legacy_sect]\n",
                    "activate = 0\n",
                ),
            )
            .expect("写入禁用 legacy provider 的 OpenSSL 配置");
            let config_path = config.to_string_lossy().into_owned();
            let fallback = run_p12_validation_script(
                &script,
                temp.path(),
                &legacy_base64,
                &legacy_password,
                Some(binary.as_path()),
                &[("OPENSSL_CONF", config_path.as_str())],
            );
            let fallback_stdout = String::from_utf8_lossy(&fallback.stdout);
            assert!(
                fallback.status.success(),
                "{label} 在配置未启用 legacy provider 时回退解析失败: {}",
                String::from_utf8_lossy(&fallback.stderr)
            );
            assert!(
                fallback_stdout.contains("using -legacy")
                    || fallback_stdout.contains("using -provider"),
                "{label} 应通过 legacy/provider 回退成功: {fallback_stdout}"
            );
        }
    }
}

/// 通过模拟 OpenSSL 验证 provider 回退顺序，且全部失败时绝不误判通过。
#[cfg(unix)]
#[test]
fn release_workflow_p12_validation_exercises_legacy_and_provider_fallback_matrix() {
    let temp = tempfile::tempdir().expect("tempdir");
    let script = extract_p12_validation_script();
    let mock = temp.path().join("mock-openssl.sh");
    fs::write(
        &mock,
        r#"#!/bin/sh
if [ "${1:-}" = "version" ]; then
  echo "mock OpenSSL 3.0.0"
  exit 0
fi
printf '%s\n' "$*" >> "${MOCK_ARG_LOG:?}"
case "${MOCK_MODE:?}" in
  legacy_only)
    case " $* " in *" -legacy "*) exit 0 ;; esac
    ;;
  provider_default_then_legacy)
    case "$*" in *"-provider default -provider legacy"*) exit 0 ;; esac
    ;;
  provider_legacy_then_default)
    case "$*" in *"-provider legacy -provider default"*) exit 0 ;; esac
    ;;
esac
echo "Mac verify error: invalid password?" >&2
exit 1
"#,
    )
    .expect("写入模拟 openssl");
    fs::set_permissions(&mock, fs::Permissions::from_mode(0o755)).expect("chmod mock openssl");

    let cases = [
        ("legacy_only", "using -legacy", 2usize, "-legacy"),
        (
            "provider_default_then_legacy",
            "using -provider default -provider legacy",
            3usize,
            "-provider default -provider legacy",
        ),
        (
            "provider_legacy_then_default",
            "using -provider legacy -provider default",
            4usize,
            "-provider legacy -provider default",
        ),
    ];
    for (mode, expected_stdout, expected_attempts, expected_args) in cases {
        let log = temp.path().join(format!("{mode}.log"));
        let log_path = log.to_string_lossy().into_owned();
        let outcome = run_p12_validation_script(
            &script,
            temp.path(),
            "YWJj",
            "fixture-password",
            Some(mock.as_path()),
            &[("MOCK_MODE", mode), ("MOCK_ARG_LOG", log_path.as_str())],
        );
        let stdout = String::from_utf8_lossy(&outcome.stdout);
        assert!(
            outcome.status.success(),
            "模拟模式 {mode} 应回退成功: {}",
            String::from_utf8_lossy(&outcome.stderr)
        );
        assert!(
            stdout.contains(expected_stdout),
            "模拟模式 {mode} 应命中预期回退组合: {stdout}"
        );
        let attempts: Vec<String> = fs::read_to_string(&log)
            .expect("读取模拟参数日志")
            .lines()
            .map(str::to_string)
            .collect();
        assert_eq!(
            attempts.len(),
            expected_attempts,
            "回退尝试次数不符: {attempts:?}"
        );
        assert!(
            attempts
                .last()
                .is_some_and(|args| args.contains(expected_args)),
            "最后一次尝试应携带 {expected_args}: {attempts:?}"
        );
    }

    let failure_log = temp.path().join("always-fail.log");
    let failure_log_path = failure_log.to_string_lossy().into_owned();
    let failed = run_p12_validation_script(
        &script,
        temp.path(),
        "YWJj",
        "fixture-password",
        Some(mock.as_path()),
        &[
            ("MOCK_MODE", "always_fail"),
            ("MOCK_ARG_LOG", failure_log_path.as_str()),
        ],
    );
    assert!(!failed.status.success(), "全部回退耗尽时必须失败");
    let failed_stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(
        failed_stderr.contains("PKCS#12 validation failed after 4 attempts"),
        "耗尽回退应输出尝试次数: {failed_stderr}"
    );
    assert!(
        failed_stderr.contains("Mac verify error: invalid password?"),
        "耗尽回退应保留底层错误原因: {failed_stderr}"
    );
    assert!(
        !String::from_utf8_lossy(&failed.stdout).contains("Verified"),
        "全部失败时不得输出成功信息"
    );
    let failure_attempts: Vec<String> = fs::read_to_string(&failure_log)
        .expect("读取失败参数日志")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(failure_attempts.len(), 4, "应尝试全部四种解析组合");
}
