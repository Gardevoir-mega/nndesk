//! macOS 固定代码签名脚本、发布工作流与敏感产物防泄漏的回归测试。
//!
//! @author kongweiguang

use std::{fs, path::Path, process::Command};

const GENERATE_BASH: &str = include_str!("../../../scripts/generate-macos-signing-cert.sh");
const GENERATE_PS1: &str = include_str!("../../../scripts/generate-macos-signing-cert.ps1");
const PREPARE_KEYCHAIN: &str = include_str!("../../../scripts/prepare-macos-signing-keychain.sh");
const CLEANUP_KEYCHAIN: &str = include_str!("../../../scripts/cleanup-macos-signing-keychain.sh");
const PACKAGE_MACOS: &str = include_str!("../../../scripts/package-macos-dmg.sh");
const SMOKE_MACOS: &str = include_str!("../../../scripts/smoke-macos-dmg.sh");
const VERIFY_CERT: &str = include_str!("../../../scripts/verify-macos-signing-cert.sh");
const VERIFY_APP: &str = include_str!("../../../scripts/verify-macos-app-signing.sh");
const RELEASE_WORKFLOW: &str = include_str!("../../../.github/workflows/release.yml");
const GITIGNORE: &str = include_str!("../../../.gitignore");

fn normalized(script: &str) -> String {
    script.replace("\r\n", "\n")
}

/// 锁定 Bash 证书生成脚本离线、无 Python/Node、使用兼容 macOS 的 P12 算法并具备覆盖保护。
#[test]
fn bash_certificate_generator_is_offline_compatible_and_transactional() {
    let script = normalized(GENERATE_BASH);
    for required in [
        "#!/usr/bin/env bash",
        "@author kongweiguang",
        "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096",
        "openssl req -x509 -new",
        "-sha256",
        "-days 36500",
        "extendedKeyUsage = critical,codeSigning",
        "basicConstraints = critical,CA:FALSE",
        "PBE-SHA1-3DES",
        "-macalg sha1",
        "-passout env:P12_PASSWORD",
        "openssl rand -hex 24",
        "umask 077",
        "chmod 600",
        "Refusing to overwrite existing certificate files",
        "WARNING: --force will generate a new certificate identity",
        ".nndesk-signing-stage.XXXXXX",
        ".nndesk-signing-backup.XXXXXX",
        "trap rollback_and_cleanup EXIT",
        "SHA1_FINGERPRINT=",
        "NOT_AFTER=",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
        "nndesk-macos-signing.key",
    ] {
        assert!(
            script.contains(required),
            "Bash 证书生成脚本缺少必要实现: {required}"
        );
    }
    for forbidden in ["python ", "python3", "node ", "curl ", "wget "] {
        assert!(
            !script.contains(forbidden),
            "Bash 证书生成脚本不得依赖外部运行时或网络工具: {forbidden}"
        );
    }
    assert!(
        !script.contains("-passout pass:"),
        "P12 密码不得以明文命令行参数或固定密码形式传入"
    );
}

/// 锁定 PowerShell 脚本使用 .NET CertificateRequest、SHA-256、Code Signing EKU、随机密码与事务式覆盖。
#[test]
fn powershell_certificate_generator_uses_dotnet_and_matches_macos_requirements() {
    let script = normalized(GENERATE_PS1);
    for required in [
        "@author kongweiguang",
        "param(",
        "$OutputDir = 'macos-signing'",
        "$CommonName = 'nnDesk Release Signing'",
        "[switch]$Force",
        "CertificateRequest]::new(",
        "RSA]::Create(4096)",
        "HashAlgorithmName]::SHA256",
        "1.3.6.1.5.5.7.3.3",
        "AddDays(36500)",
        "RandomNumberGenerator]::Create()",
        "X509ContentType]::Pfx",
        "nndesk-macos-signing.crt",
        "nndesk-macos-signing.p12",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
        "COMMON_NAME=",
        "SHA1_FINGERPRINT=",
        "NOT_AFTER=",
        "icacls.exe",
        "Refusing to overwrite existing certificate files",
        "Publish-Artifacts",
        ".nndesk-signing-stage-",
        ".nndesk-signing-backup-",
        "Format-GmtTime",
    ] {
        assert!(
            script.contains(required),
            "PowerShell 证书生成脚本缺少必要实现: {required}"
        );
    }
    assert!(
        !script.contains("openssl.exe")
            && !script.contains("& openssl")
            && !script.contains("bash "),
        "PowerShell 证书生成脚本不得调用 OpenSSL 或 Bash"
    );
}

/// 锁定临时 Keychain 导入/清理脚本非交互、NUL 精确保存 Search List、失败 trap 回滚与可靠清理。
#[test]
fn keychain_scripts_restore_exact_search_list_and_cleanup_on_failure() {
    let prepare = normalized(PREPARE_KEYCHAIN);
    for required in [
        "@author kongweiguang",
        "MACOS_SIGNING_P12_BASE64",
        "MACOS_SIGNING_P12_PASSWORD",
        "MACOS_SIGNING_CERT_CN",
        "DEFAULT_COMMON_NAME=\"nnDesk Release Signing\"",
        "security create-keychain",
        "security set-keychain-settings",
        "security unlock-keychain",
        "security import",
        "-A -T /usr/bin/codesign -T /usr/bin/security",
        "security set-key-partition-list",
        "security find-certificate",
        "security find-identity -p codesigning",
        "parse_search_list_to_nul",
        "printf '%s\\0'",
        "original-search-list.nul",
        "security list-keychains -d user -s \"${append_entries[@]}\" \"$KEYCHAIN_PATH\"",
        "trap cleanup_on_exit EXIT",
        "restore_search_list_from_file",
        "rm -f \"$P12_FILE\"",
        "export_environment",
        "GITHUB_ENV",
        "env.sh",
    ] {
        assert!(
            prepare.contains(required),
            "Keychain 导入脚本缺少必要实现: {required}"
        );
    }
    assert!(
        prepare.find("security list-keychains -d user >").is_some(),
        "必须在追加临时 Keychain 前备份原始用户 Search List"
    );
    assert!(
        !prepare.contains("security delete-keychain") || prepare.contains("cleanup_on_exit"),
        "导入失败必须通过 EXIT trap 清理"
    );

    let cleanup = normalized(CLEANUP_KEYCHAIN);
    for required in [
        "@author kongweiguang",
        "MACOS_SIGNING_KEYCHAIN_DIR",
        "parse_search_list_to_nul",
        "printf '%s\\0'",
        "restore_search_list_from_file \"$original_list\"",
        "cmp -s \"$original_list\" \"$TEMP_CUR\"",
        "security delete-keychain",
        "rm -rf \"$WORK_DIR\"",
        "trap cleanup_temp_state EXIT",
    ] {
        assert!(
            cleanup.contains(required),
            "Keychain 清理脚本缺少必要实现: {required}"
        );
    }
    let cleanup_main = cleanup
        .split_once("\nmain() {\n")
        .expect("cleanup main function")
        .1;
    assert!(
        cleanup_main
            .find("restore_search_list_from_file \"$original_list\"")
            .unwrap()
            < cleanup_main.find("security delete-keychain").unwrap(),
        "必须先恢复原始 Search List 再删除临时 Keychain"
    );
}

/// 锁定打包脚本固定证书签名、inside-out 顺序、Bundle ID 读取与 Designated Requirement 精确校验。
#[test]
fn macos_packaging_uses_fixed_certificate_and_exact_designated_requirement() {
    let script = normalized(PACKAGE_MACOS);
    for required in [
        "MACOS_SIGNING_CERT_CN",
        "MACOS_SIGNING_CERT_SHA1",
        "MACOS_SIGNING_KEYCHAIN_PATH",
        "CFBundleIdentifier",
        "security find-certificate -c \"$MACOS_SIGNING_CERT_CN\"",
        "codesign --force --sign - --timestamp=none \"$APP_DIR/Contents/MacOS/nndesk-host\"",
        "codesign --force --sign - --timestamp=none \"$APP_DIR\"",
        "codesign --force --sign \"$SIGN_IDENTITY\" --timestamp=none \"$APP_DIR/Contents/MacOS/nndesk-host\"",
        "codesign --force --sign \"$SIGN_IDENTITY\" --timestamp=none \"$APP_DIR\"",
        "codesign --verify --strict \"$APP_DIR/Contents/MacOS/nndesk-host\"",
        "codesign --verify --deep --strict \"$APP_DIR\"",
        "EXPECTED_DR=\"identifier \\\"$BUNDLE_ID\\\" and certificate leaf = H\\\"",
        "*cdhash*",
    ] {
        assert!(
            script.contains(required),
            "macOS 打包脚本缺少固定签名实现: {required}"
        );
    }
    let adhoc_host = script
        .find("codesign --force --sign - --timestamp=none \"$APP_DIR/Contents/MacOS/nndesk-host\"")
        .unwrap();
    let adhoc_app = script
        .find("codesign --force --sign - --timestamp=none \"$APP_DIR\"")
        .unwrap();
    let stable_host = script
        .find("codesign --force --sign \"$SIGN_IDENTITY\" --timestamp=none \"$APP_DIR/Contents/MacOS/nndesk-host\"")
        .unwrap();
    let stable_app = script
        .find("codesign --force --sign \"$SIGN_IDENTITY\" --timestamp=none \"$APP_DIR\"")
        .unwrap();
    assert!(adhoc_host < adhoc_app && stable_host < stable_app);
    let signing_lines = script
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("codesign ") && line.contains("--sign"))
        .collect::<Vec<_>>();
    assert_eq!(signing_lines.len(), 4, "打包脚本应仅包含四处签名调用");
    for line in signing_lines {
        assert!(
            line.contains("--timestamp=none"),
            "所有 codesign 签名调用必须显式禁用时间戳: {line}"
        );
        assert!(!line.contains("--deep"), "签名命令禁止递归签名: {line}");
        assert!(
            !line.contains(" -r ") && !line.contains(" -r="),
            "签名命令不得放宽 DR: {line}"
        );
    }
}

/// 锁定 Smoke Test 精确校验证书身份、叶子指纹与 Designated Requirement 并拒绝 cdhash 退化。
#[test]
fn macos_smoke_rejects_cdhash_and_requires_exact_designated_requirement() {
    let script = normalized(SMOKE_MACOS);
    for required in [
        "MACOS_SIGNING_CERT_SHA1",
        "MACOS_SIGNING_CERT_CN",
        "resources/macos/Info.plist",
        "EXPECTED_BUNDLE_ID",
        "extract_leaf_sha1",
        "codesign -d --extract-certificates",
        "verify_stable_identity",
        "Authority=$EXPECTED_CERT_CN",
        "*cdhash*",
        "expected_dr=\"identifier \\\"$expected_identifier\\\" and certificate leaf = H\\\"$EXPECTED_CERT_SHA1_LOWER\\\"\"",
        "codesign --verify --strict \"$app/Contents/MacOS/nndesk-host\"",
        "codesign --verify --deep --strict \"$app\"",
        "verify_stable_identity \"$app/Contents/MacOS/nndesk-host\"",
        "verify_stable_identity \"$app\" \"$label\" \"$bundle_id\"",
    ] {
        assert!(
            script.contains(required),
            "macOS Smoke 脚本缺少稳定签名校验: {required}"
        );
    }
}

/// 锁定 release.yml 仅在 macOS Runner 导入证书、校验 Secrets、支持旧 Tag 回退且始终清理 Keychain。
#[test]
fn release_workflow_gates_macos_signing_and_supports_old_tags() {
    for required in [
        "push:",
        "tags:",
        "- \"v*\"",
        "workflow_dispatch:",
        "Detect macOS stable signing scripts in release tag",
        "id: macos_signing",
        "steps.macos_signing.outputs.stable == 'true'",
        "Validate macOS signing secrets and P12 Base64",
        "secrets.MACOS_SIGNING_P12_BASE64",
        "secrets.MACOS_SIGNING_P12_PASSWORD",
        "vars.MACOS_SIGNING_CERT_CN",
        "Import macOS signing certificate into temporary keychain",
        "bash scripts/prepare-macos-signing-keychain.sh",
        "Restore keychain search list and remove macOS signing keychain",
        "if: always() && runner.os == 'macOS' && steps.macos_signing.outputs.stable == 'true'",
        "bash scripts/cleanup-macos-signing-keychain.sh",
        "secrets.NNDESK_UPDATE_PRIVATE_KEY",
        "vars.NNDESK_UPDATE_PUBLIC_KEY_BASE64",
        "scripts/create-update-manifest.py",
    ] {
        assert!(
            RELEASE_WORKFLOW.contains(required),
            "release.yml 缺少必要签名/发布契约: {required}"
        );
    }
    assert!(
        !RELEASE_WORKFLOW.contains("environment:"),
        "release.yml 不得声明 environment 导致读取不到 Repository Secrets"
    );

    let import_step = RELEASE_WORKFLOW
        .split_once("- name: Import macOS signing certificate into temporary keychain")
        .expect("macOS 证书导入步骤")
        .1
        .split_once("- name: Install Linux system and packaging dependencies")
        .expect("导入步骤结束位置")
        .0;
    assert!(
        import_step
            .contains("if: runner.os == 'macOS' && steps.macos_signing.outputs.stable == 'true'"),
        "证书导入只能运行在包含稳定脚本的 macOS Runner 上"
    );
}

/// 锁定 .gitignore 对默认输出目录与全部证书敏感文件模式的保护。
#[test]
fn gitignore_blocks_all_sensitive_signing_artifacts() {
    for pattern in [
        "/macos-signing/",
        "*.key",
        "*.p12",
        "p12-password.txt",
        "p12-base64.txt",
    ] {
        assert!(
            GITIGNORE.lines().any(|line| line.trim() == pattern),
            ".gitignore 缺少敏感产物忽略规则: {pattern}"
        );
    }
}

/// 锁定独立证书/应用验证脚本覆盖 P12、EKU、指纹、DR、Entitlements、spctl 与版本对比能力。
#[test]
fn verification_scripts_cover_certificate_and_application_identity() {
    let cert = normalized(VERIFY_CERT);
    for required in [
        "openssl pkcs12",
        "openssl x509",
        "Code Signing",
        "checkend 0",
        "SHA1_FINGERPRINT",
        "NOT_AFTER",
        "P12_BASE64_MATCH=ok",
        "CERTIFICATE_VERIFICATION=PASS",
    ] {
        assert!(
            cert.contains(required),
            "证书验证脚本缺少必要校验: {required}"
        );
    }
    let app = normalized(VERIFY_APP);
    for required in [
        "codesign -dvvv",
        "codesign -d -r -",
        "codesign --verify --deep --strict",
        "codesign -d --entitlements :-",
        "security verify-cert",
        "spctl --assess",
        "DESIGNATED_REQUIREMENT",
        "*cdhash*",
        "CERT_SHA1=",
        "--compare",
        "COMPARE_",
        "APP_SIGNING_VERIFICATION=PASS",
    ] {
        assert!(
            app.contains(required),
            "应用签名验证脚本缺少必要校验: {required}"
        );
    }
}

/// 在 Unix 环境实际执行 Bash 生成与独立校验脚本，并验证默认拒绝覆盖。
#[cfg(unix)]
#[test]
fn bash_generator_creates_verifiable_certificate_and_refuses_overwrite() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let temp = tempfile::tempdir().expect("tempdir");
    let out_dir = temp.path().join("macos-signing");

    let generated = Command::new("bash")
        .arg(root.join("scripts/generate-macos-signing-cert.sh"))
        .arg("--out-dir")
        .arg(&out_dir)
        .current_dir(temp.path())
        .output()
        .expect("run bash certificate generator");
    assert!(
        generated.status.success(),
        "generator failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    for name in [
        "nndesk-macos-signing.crt",
        "nndesk-macos-signing.p12",
        "nndesk-macos-signing.key",
        "p12-base64.txt",
        "p12-password.txt",
        "cert-info.txt",
    ] {
        assert!(
            out_dir.join(name).is_file(),
            "missing generated file: {name}"
        );
    }
    let info = fs::read_to_string(out_dir.join("cert-info.txt")).unwrap();
    assert!(info.contains("COMMON_NAME=nnDesk Release Signing"));
    assert!(info.contains("SHA1_FINGERPRINT="));
    assert!(info.contains("NOT_AFTER="));

    let verified = Command::new("bash")
        .arg(root.join("scripts/verify-macos-signing-cert.sh"))
        .arg("--out-dir")
        .arg(&out_dir)
        .current_dir(temp.path())
        .output()
        .expect("run bash certificate verifier");
    assert!(
        verified.status.success(),
        "verifier failed: {}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let verification_stdout = String::from_utf8_lossy(&verified.stdout);
    assert!(verification_stdout.contains("CERTIFICATE_VERIFICATION=PASS"));

    let overwrite_attempt = Command::new("bash")
        .arg(root.join("scripts/generate-macos-signing-cert.sh"))
        .arg("--out-dir")
        .arg(&out_dir)
        .current_dir(temp.path())
        .output()
        .expect("run overwrite attempt");
    assert!(
        !overwrite_attempt.status.success(),
        "默认必须拒绝覆盖已有证书文件"
    );
    assert!(
        String::from_utf8_lossy(&overwrite_attempt.stderr)
            .contains("Refusing to overwrite existing certificate files"),
        "覆盖保护必须输出明确提示"
    );
}
