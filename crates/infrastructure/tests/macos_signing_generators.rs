//! macOS 稳定签名生成器回归测试：行为验证 Bash 生成器的事务性提交、回滚与 OpenSSL 产物格式，
//! 并静态锁死 Bash/PowerShell 生成器的证书扩展、覆盖检查与格式化契约。
//!
//! 这些测试验证的是开发者本地离线生成证书的工具脚本，不参与 GitHub Actions release 签名流程，
//! 因此默认标记为 ignored、不进入常规 CI 门禁；需要验证生成器时请在本地手动执行：
//! `cargo test -p nndesk-infrastructure --test macos_signing_generators -- --ignored`。
//!
//! @author kongweiguang

#[cfg(unix)]
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[cfg(unix)]
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// 静态锁死 Bash 生成器与 PowerShell 生成器的安全不变量与覆盖/事务契约。
#[ignore = "离线开发者证书生成工具测试，不在 CI 默认运行；本地用 -- --ignored 手动执行"]
#[test]
fn macos_signing_generators_keep_safe_invariants() {
    let generator =
        include_str!("../../../scripts/generate-macos-signing-cert.sh").replace("\r\n", "\n");
    for required in [
        "basicConstraints = critical,CA:FALSE",
        "keyUsage = critical,digitalSignature",
        "extendedKeyUsage = critical,codeSigning",
        "openssl req -x509",
        "openssl pkcs12 -export",
        "-certpbe PBE-SHA1-3DES",
        "-keypbe PBE-SHA1-3DES",
        "-macalg sha1",
        "nndesk-macos-signing.key",
        "nndesk-macos-signing.crt",
        "nndesk-macos-signing.p12",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
        "BACKUP_DIR=",
        "rollback_commit",
        "2>\"$STAGE_DIR/keygen.stderr\"",
        "cat \"$STAGE_DIR/keygen.stderr\" >&2",
        "# 输出命令行参数帮助文本，供 --help 与非法参数报错路径复用。\nusage() {",
    ] {
        assert!(
            generator.contains(required),
            "Bash 生成器缺少约束: {required}"
        );
    }
    let generator_code: Vec<&str> = generator
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .collect();
    assert!(
        !generator_code.iter().any(|line| line.contains("-quiet")),
        "LibreSSL 不支持 -quiet，必须用临时 stderr 文件捕获进度"
    );

    let powershell =
        include_str!("../../../scripts/generate-macos-signing-cert.ps1").replace("\r\n", "\n");
    for required in [
        "nndesk-macos-signing.p12",
        "nndesk-macos-signing.crt",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
        "Test-Path -LiteralPath $outputPaths[$name]",
        ".staging-$runId",
        ".backup-$runId",
        "$committed = $false",
        "if (-not $committed)",
        "$backedUpNames",
        "$installedNames",
        "1.3.6.1.5.5.7.3.3",
        "CreateSelfSigned",
        "Pkcs12",
        "CultureInfo]::InvariantCulture",
        "[char]' '",
        "$notAfterText = \"$monthText $dayText $clockText $yearText GMT\"",
    ] {
        assert!(
            powershell.contains(required),
            "PowerShell 生成器缺少约束: {required}"
        );
    }
    assert!(powershell.contains(r#"-replace "`r`n", "`n""#));
    assert!(!powershell.contains("'MMM d HH:mm:ss yyyy'"));
    assert_eq!(
        powershell
            .matches("$request.CertificateExtensions.Add(")
            .count(),
        4
    );
    assert_eq!(
        powershell
            .matches("[void]$request.CertificateExtensions.Add(")
            .count(),
        4
    );
}

/// 写入测试用可执行桩脚本并赋予 0755 权限。
#[cfg(unix)]
fn write_unix_executable(path: &Path, contents: &str) {
    fs::write(path, contents).expect("write executable");
    let mut permissions = fs::metadata(path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod executable");
}

/// 将测试桩目录前置到现有 PATH，保留系统 openssl/mktemp/bash 等真实工具。
#[cfg(unix)]
fn path_with_prefix(prefix: &Path) -> std::ffi::OsString {
    let mut entries = vec![prefix.to_path_buf()];
    if let Some(existing) = std::env::var_os("PATH") {
        entries.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(entries).expect("join PATH")
}

/// 断言子进程成功，并在失败时输出完整 stdout/stderr 便于定位。
#[cfg(unix)]
fn assert_output_success(output: &std::process::Output, label: &str) {
    assert!(
        output.status.success(),
        "{label} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// 解析 `KEY=VALUE` 形式的 GITHUB_ENV 与 cert-info 文本为键值表。
#[cfg(unix)]
fn parse_env_lines(contents: &str) -> BTreeMap<String, String> {
    contents
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

/// 通过 shell 查找测试所需真实工具路径，避免硬编码 macOS/Linux 差异目录。
#[cfg(unix)]
fn resolve_tool(name: &str) -> String {
    let output = Command::new("sh")
        .args(["-c", &format!("command -v {name}")])
        .output()
        .expect("resolve tool");
    assert_output_success(&output, name);
    String::from_utf8(output.stdout)
        .expect("utf8 tool path")
        .trim()
        .to_owned()
}

/// 行为验证 Bash 生成器：真实 OpenSSL 生成可解析证书与 P12、全量拒绝覆盖、强制轮换中途失败完整回滚、
/// 密钥生成失败回显 stderr 且不残留暂存文件。
#[cfg(unix)]
#[ignore = "离线开发者证书生成工具测试，不在 CI 默认运行；本地用 -- --ignored 手动执行"]
#[test]
fn macos_signing_cert_generator_is_transactional_and_produces_valid_identity() {
    let temp = tempfile::tempdir().expect("tempdir");
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/generate-macos-signing-cert.sh");
    let output_dir = temp.path().join("signing output with spaces");
    let output = Command::new("bash")
        .arg(&script)
        .args(["--out-dir"])
        .arg(&output_dir)
        .args(["--cn", "nnDesk Test Signing", "--days", "400"])
        .output()
        .expect("run bash generator");
    assert_output_success(&output, "generate-macos-signing-cert.sh");
    assert!(
        output.stderr.is_empty(),
        "成功路径不得泄漏 RSA 进度或警告: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let names = [
        "nndesk-macos-signing.key",
        "nndesk-macos-signing.crt",
        "nndesk-macos-signing.p12",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
    ];
    assert_eq!(
        fs::metadata(&output_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::read_dir(&output_dir).unwrap().count(), names.len());
    for name in names {
        let path = output_dir.join(name);
        assert!(path.is_file(), "缺少生成产物: {name}");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "签名敏感文件权限必须为 0600: {name}"
        );
    }

    let crt_path = output_dir.join("nndesk-macos-signing.crt");
    let key_path = output_dir.join("nndesk-macos-signing.key");
    let p12_path = output_dir.join("nndesk-macos-signing.p12");
    let password_path = output_dir.join("p12-password.txt");
    let crt_text = fs::read_to_string(&crt_path).unwrap();
    assert!(crt_text.starts_with("-----BEGIN CERTIFICATE-----\n"));
    assert!(crt_text.ends_with("-----END CERTIFICATE-----\n"));
    assert!(!crt_text.contains('\r'), "PEM 证书必须使用 LF 换行");
    let key_text = fs::read_to_string(&key_path).unwrap();
    assert!(key_text.contains("PRIVATE KEY-----"));
    assert!(!key_text.contains('\r'), "PEM 私钥必须使用 LF 换行");

    let info = parse_env_lines(&fs::read_to_string(output_dir.join("cert-info.txt")).unwrap());
    assert_eq!(info["COMMON_NAME"], "nnDesk Test Signing");
    let texture = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&crt_path)
        .args(["-noout", "-text"])
        .output()
        .expect("inspect cert");
    assert_output_success(&texture, "openssl x509 -text");
    let cert_text = String::from_utf8_lossy(&texture.stdout);
    for required in ["CA:FALSE", "Digital Signature", "Code Signing"] {
        assert!(
            cert_text.contains(required),
            "证书缺少 X509 扩展: {required}"
        );
    }
    let fingerprint = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&crt_path)
        .args(["-noout", "-fingerprint", "-sha1"])
        .output()
        .expect("inspect fingerprint");
    assert_output_success(&fingerprint, "openssl x509 -fingerprint");
    let fingerprint_text = String::from_utf8_lossy(&fingerprint.stdout);
    let actual_sha1 = fingerprint_text
        .trim()
        .split_once('=')
        .expect("fingerprint separator")
        .1
        .replace(':', "")
        .to_uppercase();
    assert_eq!(info["CERT_SHA1"], actual_sha1);
    let enddate = Command::new("openssl")
        .args(["x509", "-in"])
        .arg(&crt_path)
        .args(["-noout", "-enddate"])
        .output()
        .expect("inspect enddate");
    assert_output_success(&enddate, "openssl x509 -enddate");
    let enddate_text = String::from_utf8_lossy(&enddate.stdout);
    let actual_not_after = enddate_text
        .trim()
        .split_once('=')
        .expect("enddate separator")
        .1;
    assert_eq!(info["NOT_AFTER"], actual_not_after);

    let p12_bytes = fs::read(&p12_path).unwrap();
    assert_eq!(
        fs::read_to_string(output_dir.join("p12-base64.txt")).unwrap(),
        STANDARD.encode(&p12_bytes)
    );
    let password = fs::read_to_string(&password_path).unwrap();
    assert_eq!(password.len(), 48);
    assert!(password.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let p12_check = Command::new("openssl")
        .args(["pkcs12", "-in"])
        .arg(&p12_path)
        .arg("-passin")
        .arg(format!("pass:{password}"))
        .arg("-noout")
        .output()
        .expect("verify p12");
    assert_output_success(&p12_check, "openssl pkcs12 parse");

    // 任意一个既有输出文件（包括过去遗漏的 base64 与 cert-info）都必须触发拒绝覆盖。
    for name in names {
        let dir = temp
            .path()
            .join(format!("refuse-{}", name.replace('.', "_")));
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join(name);
        fs::write(&target, b"keep-existing").unwrap();
        let refused = Command::new("bash")
            .arg(&script)
            .arg("--out-dir")
            .arg(&dir)
            .output()
            .expect("run bash generator refusal");
        assert!(
            !refused.status.success(),
            "已存在 {name} 时默认必须拒绝覆盖"
        );
        assert_eq!(fs::read(&target).unwrap(), b"keep-existing");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    }

    // 强制轮换中途安装失败时，必须还原全部旧文件且清除暂存/备份目录。
    let old_dir = temp.path().join("force-rollback");
    let initial = Command::new("bash")
        .arg(&script)
        .arg("--out-dir")
        .arg(&old_dir)
        .args(["--days", "365"])
        .output()
        .expect("initial generator run");
    assert_output_success(&initial, "initial generator");
    let snapshot: BTreeMap<&str, Vec<u8>> = names
        .iter()
        .map(|name| (*name, fs::read(old_dir.join(name)).unwrap()))
        .collect();
    let mv_bin = temp.path().join("mv-fail-bin");
    fs::create_dir_all(&mv_bin).unwrap();
    let real_mv = resolve_tool("mv");
    let mv_wrapper = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\nsrc=\"${{1:-}}\"\ndst=\"${{2:-}}\"\nif [[ \"$src\" == *\".staging.\"* && \"$dst\" == *\"/cert-info.txt\" ]]; then\n  echo 'injected mv failure' >&2\n  exit 97\nfi\nexec \"{real_mv}\" \"$@\"\n"
    );
    write_unix_executable(&mv_bin.join("mv"), &mv_wrapper);
    let failed_force = Command::new("bash")
        .arg(&script)
        .arg("--out-dir")
        .arg(&old_dir)
        .args(["--days", "500", "--force"])
        .env("PATH", path_with_prefix(&mv_bin))
        .output()
        .expect("run failing force generator");
    assert!(!failed_force.status.success());
    assert!(
        String::from_utf8_lossy(&failed_force.stderr).contains("injected mv failure"),
        "失败 stderr 应保留底层原因"
    );
    for (name, expected) in &snapshot {
        assert_eq!(
            &fs::read(old_dir.join(name)).unwrap(),
            expected,
            "--force 中途失败必须回滚旧文件: {name}"
        );
    }
    assert_eq!(fs::read_dir(&old_dir).unwrap().count(), names.len());

    // 密钥生成失败时必须回显 OpenSSL stderr，并清理暂存目录。
    let fail_bin = temp.path().join("openssl-fail-bin");
    fs::create_dir_all(&fail_bin).unwrap();
    let real_openssl = resolve_tool("openssl");
    let openssl_wrapper = format!(
        "#!/usr/bin/env bash\nif [[ \"${{1:-}}\" == req ]]; then\n  echo 'simulated keygen failure detail' >&2\n  exit 23\nfi\nexec \"{real_openssl}\" \"$@\"\n"
    );
    write_unix_executable(&fail_bin.join("openssl"), &openssl_wrapper);
    let fail_dir = temp.path().join("keygen-failure");
    let failed_keygen = Command::new("bash")
        .arg(&script)
        .arg("--out-dir")
        .arg(&fail_dir)
        .env("PATH", path_with_prefix(&fail_bin))
        .output()
        .expect("run failing keygen generator");
    assert!(!failed_keygen.status.success());
    let stderr = String::from_utf8_lossy(&failed_keygen.stderr);
    assert!(stderr.contains("simulated keygen failure detail"));
    assert!(stderr.contains("failed to generate RSA code-signing key and certificate"));
    assert_eq!(fs::read_dir(&fail_dir).unwrap().count(), 0);
}
