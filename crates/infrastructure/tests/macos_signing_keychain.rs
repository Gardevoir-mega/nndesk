//! macOS 稳定签名 keychain/workflow 回归测试：覆盖前置 Secret 校验顺序、安全 search list 追加与恢复、
//! 带空格引号路径逐项保留、失败回滚清理，以及 PowerShell/脚本静态契约。
//!
//! @author kongweiguang

#[cfg(unix)]
use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

#[cfg(unix)]
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// 提取 workflow 中指定名称 step 的完整 YAML 片段（直到下一个 6 空格缩进的 `- name:` 步骤）。
fn workflow_step<'a>(workflow: &'a str, name: &str) -> &'a str {
    let marker = format!("- name: {name}\n");
    let start = workflow
        .find(&marker)
        .unwrap_or_else(|| panic!("缺少 workflow step: {name}"))
        + marker.len();
    let rest = &workflow[start..];
    rest.split("\n      - name: ").next().unwrap_or(rest)
}

/// 验证发布 workflow 在编译前校验 macOS Secret，不复用无引号的 search list 命令替换，
/// 且无论打包成功失败都调用 cleanup 脚本恢复原始 search list 与清理临时 keychain。
#[test]
fn macos_release_workflow_validates_secrets_early_and_cleans_up_safely() {
    let workflow = include_str!("../../../.github/workflows/release.yml").replace("\r\n", "\n");
    let detect_index = workflow
        .find("- name: Detect macOS stable signing support in checked-out tag")
        .expect("缺少稳定签名能力检测步骤");
    let validate_index = workflow
        .find("- name: Validate macOS signing secrets")
        .expect("缺少前置 Secret 校验步骤");
    let rust_index = workflow
        .find("- name: Install Rust toolchain from rust-toolchain.toml")
        .expect("缺少 Rust 工具链安装步骤");
    let import_index = workflow
        .find("- name: Import macOS signing certificate into temporary keychain")
        .expect("缺少证书导入步骤");
    let package_index = workflow
        .find("- name: Package and smoke-test macOS DMG and updater archive")
        .expect("缺少 macOS 打包步骤");
    let cleanup_index = workflow
        .find("- name: Remove temporary macOS signing keychain")
        .expect("缺少临时 keychain 清理步骤");
    assert!(
        detect_index < validate_index
            && validate_index < rust_index
            && rust_index < import_index
            && import_index < package_index
            && package_index < cleanup_index,
        "workflow 必须先检测并校验 Secret 再安装 Rust/构建，最后在打包后执行清理"
    );

    let detect = workflow_step(
        &workflow,
        "Detect macOS stable signing support in checked-out tag",
    );
    for required in [
        "if: runner.os == 'macOS'",
        "id: macos_sign",
        "[[ -f scripts/prepare-macos-signing-keychain.sh ]]",
        "grep -q 'MACOS_SIGNING_CERT_SHA1' scripts/package-macos-dmg.sh",
        "stable=true",
        "stable=false",
    ] {
        assert!(detect.contains(required), "检测步骤缺少: {required}");
    }

    let validate = workflow_step(&workflow, "Validate macOS signing secrets");
    for required in [
        "if: runner.os == 'macOS' && steps.macos_sign.outputs.stable == 'true'",
        "secrets.MACOS_SIGNING_P12_BASE64",
        "secrets.MACOS_SIGNING_P12_PASSWORD",
        "MACOS_SIGNING_P12_BASE64 is missing or empty",
        "MACOS_SIGNING_P12_PASSWORD is missing or empty",
        "openssl base64 -d -A",
        "MACOS_SIGNING_P12_BASE64 is not valid Base64",
    ] {
        assert!(
            validate.contains(required),
            "前置 Secret 校验步骤缺少: {required}"
        );
    }

    let import = workflow_step(
        &workflow,
        "Import macOS signing certificate into temporary keychain",
    );
    assert!(
        import.contains("if: runner.os == 'macOS' && steps.macos_sign.outputs.stable == 'true'")
    );
    assert!(import.contains("bash scripts/prepare-macos-signing-keychain.sh"));

    let package = workflow_step(
        &workflow,
        "Package and smoke-test macOS DMG and updater archive",
    );
    assert!(package.contains("bash scripts/package-macos-dmg.sh"));
    assert!(package.contains("bash scripts/smoke-macos-dmg.sh"));
    assert!(
        !package.contains("list-keychains"),
        "不能再在 workflow 内临时篡改 search list"
    );
    assert!(
        !package.contains("tr -d '\"'"),
        "禁止用无引号命令替换展开钥匙串路径"
    );

    let cleanup = workflow_step(&workflow, "Remove temporary macOS signing keychain");
    assert!(cleanup.contains("if: always() && runner.os == 'macOS'"));
    assert!(cleanup.contains("bash scripts/cleanup-macos-signing-keychain.sh"));
    assert!(!cleanup.contains("steps.macos_sign.outputs.stable"));
}

/// 静态锁死 keychain 准备/清理脚本对 search list 的引用安全，以及文档与 .gitignore 的本地身份保护。
#[test]
fn macos_signing_keychain_scripts_preserve_and_restore_quoted_search_lists() {
    let prepare =
        include_str!("../../../scripts/prepare-macos-signing-keychain.sh").replace("\r\n", "\n");
    for required in [
        "MACOS_SIGNING_P12_BASE64",
        "MACOS_SIGNING_P12_PASSWORD",
        "security list-keychains -d user > \"$RAW_SEARCH_LIST\"",
        "ORIGINAL_SEARCH_LIST=",
        "printf '%s\\0' \"$item\" >> \"$ORIGINAL_SEARCH_LIST\"",
        "security list-keychains -d user -s \"$KEYCHAIN\" \"${ORIGINAL_KEYCHAINS[@]}\"",
        "restore_search_list_if_needed",
        "security import \"$P12_FILE\" -k \"$KEYCHAIN\" -P \"$P12_PASSWORD\" -T /usr/bin/codesign",
        "security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k \"$KEYCHAIN_PASSWORD\" \"$KEYCHAIN\"",
        "security find-certificate -c \"$CERT_CN\" -Z \"$KEYCHAIN\"",
        "openssl base64 -d -A",
        "printf '%s' \"$GITHUB_ENV_CONTENT\" >> \"$GITHUB_ENV\"",
        "MACOS_SIGNING_KEYCHAIN=$KEYCHAIN",
        "MACOS_SIGNING_KEYCHAIN_DIR=$SIGN_ROOT",
        "MACOS_SIGNING_IDENTITY=$CERT_SHA1",
        "MACOS_SIGNING_CERT_SHA1=$CERT_SHA1",
    ] {
        assert!(
            prepare.contains(required),
            "prepare 脚本缺少安全约束: {required}"
        );
    }
    assert!(!prepare.contains("add-trusted-cert"));
    assert!(!prepare.contains("echo \"$P12_PASSWORD\""));
    assert!(!prepare.contains("echo \"$P12_BASE64\""));
    assert!(prepare.contains(r#"ENV_FILE="$SIGN_ROOT/env.sh""#));
    assert!(prepare.contains(r#"printf -v ENV_CONTENT 'export MACOS_SIGNING_KEYCHAIN=%q"#));
    assert!(prepare.contains(r#"bash \"$SCRIPT_DIR/cleanup-macos-signing-keychain.sh\""#));

    let cleanup =
        include_str!("../../../scripts/cleanup-macos-signing-keychain.sh").replace("\r\n", "\n");
    for required in [
        "MACOS_SIGNING_KEYCHAIN",
        "MACOS_SIGNING_KEYCHAIN_DIR",
        "search-list-modified",
        "original-search-list.nul",
        "security list-keychains -d user -s \"${ORIGINAL_KEYCHAINS[@]}\"",
        "security delete-keychain \"$KEYCHAIN\"",
    ] {
        assert!(
            cleanup.contains(required),
            "cleanup 脚本缺少约束: {required}"
        );
    }
    assert!(!cleanup.contains("$(security list-keychains"));
    assert!(!prepare.contains("$(security list-keychains"));
    let gitignore = include_str!("../../../.gitignore").replace("\r\n", "\n");
    assert!(gitignore.contains("/macos-signing/"));
    let docs = include_str!("../../../docs/macos-code-signing.md").replace("\r\n", "\n");
    assert!(docs.contains("cleanup-macos-signing-keychain.sh"));
    assert!(docs.contains("安装 Rust 工具链与编译**之前**校验"));
}

#[cfg(unix)]
const MOCK_DARWIN_UNAME: &str = r#"#!/usr/bin/env bash
if [[ "${1:-}" == "-s" ]]; then
    echo Darwin
    exit 0
fi
exec /usr/bin/uname "$@"
"#;

#[cfg(unix)]
const MOCK_SECURITY: &str = r#"#!/usr/bin/env bash
set -euo pipefail
LOG="${MOCK_SECURITY_LOG:?}"
cmd="${1:-}"
shift || true
{
    printf 'CALL %s\n' "$cmd"
    for arg in "$@"; do
        printf 'ARG %s\n' "$arg"
    done
    printf 'END\n'
} >> "$LOG"
if [[ -n "${MOCK_FAIL_COMMAND:-}" && "$cmd" == "$MOCK_FAIL_COMMAND" ]]; then
    echo "mock security failure: $cmd" >&2
    exit 42
fi
case "$cmd" in
    list-keychains)
        if [[ "${1:-}" == "-d" && "${2:-}" == "user" && "${3:-}" == "-s" ]]; then
            exit 0
        fi
        if [[ "${1:-}" == "-d" && "${2:-}" == "user" && $# -eq 2 ]]; then
            printf '    "%s"\n' "$MOCK_ORIG_ONE"
            printf '    "%s"\n' "$MOCK_ORIG_TWO"
            exit 0
        fi
        echo "unexpected list-keychains args: $*" >&2
        exit 1
        ;;
    find-certificate)
        printf 'SHA-1 hash: %s\n' "$MOCK_CERT_SHA1"
        ;;
    create-keychain|set-keychain-settings|unlock-keychain|import|set-key-partition-list|delete-keychain)
        exit 0
        ;;
    *)
        echo "unexpected security command: $cmd $*" >&2
        exit 1
        ;;
esac
"#;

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

/// 解析 mock security 的 `CALL/ARG/END` 日志为参数数组列表，保留单个参数内空格。
#[cfg(unix)]
fn parse_mock_security_calls(log: &str) -> Vec<Vec<String>> {
    let mut calls = Vec::new();
    for block in log.split("END\n").filter(|block| !block.trim().is_empty()) {
        let mut lines = block.lines();
        let first = lines.next().expect("CALL line");
        let command = first.strip_prefix("CALL ").expect("CALL prefix").to_owned();
        let mut args = vec![command];
        for line in lines {
            let arg = line.strip_prefix("ARG ").expect("ARG prefix");
            args.push(arg.to_owned());
        }
        calls.push(args);
    }
    calls
}

/// 行为验证 keychain 脚本：带空格引号路径逐项保留、append/restore 参数不拆分、
/// GITHUB_ENV 写入失败触发 search list 回滚与临时目录删除、导入失败不误改 search list。
#[cfg(unix)]
#[test]
fn macos_signing_keychain_preserves_quoted_search_list_and_restores_on_failure() {
    let temp = tempfile::tempdir().expect("tempdir");
    let fake_bin = temp.path().join("bin");
    fs::create_dir_all(&fake_bin).unwrap();
    write_unix_executable(&fake_bin.join("uname"), MOCK_DARWIN_UNAME);
    write_unix_executable(&fake_bin.join("security"), MOCK_SECURITY);
    let path_env = path_with_prefix(&fake_bin);
    let runner_temp = temp.path().join("runner temp");
    fs::create_dir_all(&runner_temp).unwrap();
    let github_env = temp.path().join("github-env");
    let log = temp.path().join("security.log");
    let orig_one = "/Library/Keychains/My Login Keychain.keychain-db";
    let orig_two = "/System/Library/Keychains/System.Keychain";
    let cert_sha1 = "0123456789abcdef0123456789abcdef01234567";
    let p12_base64 = STANDARD.encode(b"fabricated-p12-payload");
    let prepare = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/prepare-macos-signing-keychain.sh");
    let cleanup = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../scripts/cleanup-macos-signing-keychain.sh");

    let prepared = Command::new("bash")
        .arg(&prepare)
        .env("PATH", &path_env)
        .env("RUNNER_TEMP", &runner_temp)
        .env("GITHUB_ENV", &github_env)
        .env("MACOS_SIGNING_P12_BASE64", &p12_base64)
        .env("MACOS_SIGNING_P12_PASSWORD", "p12 password with spaces")
        .env("MOCK_SECURITY_LOG", &log)
        .env("MOCK_ORIG_ONE", orig_one)
        .env("MOCK_ORIG_TWO", orig_two)
        .env("MOCK_CERT_SHA1", cert_sha1)
        .output()
        .expect("run prepare keychain");
    assert_output_success(&prepared, "prepare-macos-signing-keychain.sh");

    let env_map = parse_env_lines(&fs::read_to_string(&github_env).unwrap());
    let keychain = env_map["MACOS_SIGNING_KEYCHAIN"].clone();
    let sign_root = env_map["MACOS_SIGNING_KEYCHAIN_DIR"].clone();
    assert!(Path::new(&sign_root).is_dir());
    assert_eq!(Path::new(&keychain).parent(), Some(Path::new(&sign_root)));
    assert_eq!(env_map["MACOS_SIGNING_IDENTITY"], cert_sha1.to_uppercase());
    assert_eq!(env_map["MACOS_SIGNING_CERT_SHA1"], cert_sha1.to_uppercase());
    assert!(
        !Path::new(&sign_root)
            .join("nndesk-macos-signing.p12")
            .exists()
    );

    let calls = parse_mock_security_calls(&fs::read_to_string(&log).unwrap());
    let add_call = calls
        .iter()
        .find(|call| {
            call.first().map(String::as_str) == Some("list-keychains")
                && call.get(3).map(String::as_str) == Some("-s")
        })
        .expect("missing search-list add call");
    let add_args: Vec<&str> = add_call.iter().skip(1).map(String::as_str).collect();
    assert_eq!(
        add_args,
        vec!["-d", "user", "-s", keychain.as_str(), orig_one, orig_two]
    );

    let cleaned = Command::new("bash")
        .arg(&cleanup)
        .env("PATH", &path_env)
        .env("MACOS_SIGNING_KEYCHAIN", &keychain)
        .env("MACOS_SIGNING_KEYCHAIN_DIR", &sign_root)
        .env("MOCK_SECURITY_LOG", &log)
        .output()
        .expect("run cleanup keychain");
    assert_output_success(&cleaned, "cleanup-macos-signing-keychain.sh");
    assert!(!Path::new(&sign_root).exists());
    let calls = parse_mock_security_calls(&fs::read_to_string(&log).unwrap());
    let restore_call = calls
        .iter()
        .rev()
        .find(|call| {
            call.first().map(String::as_str) == Some("list-keychains")
                && call.iter().any(|arg| arg == "-s")
        })
        .expect("missing search-list restore call");
    let restore_args: Vec<&str> = restore_call.iter().skip(1).map(String::as_str).collect();
    assert_eq!(restore_args, vec!["-d", "user", "-s", orig_one, orig_two]);
    assert!(calls.iter().any(|call| {
        call.first().map(String::as_str) == Some("delete-keychain")
            && call.get(1).map(String::as_str) == Some(keychain.as_str())
    }));

    // GITHUB_ENV 写入失败发生在追加 search list 之后，必须通过 trap 恢复原始列表并清理目录。
    let fail_env = temp.path().join("github-env-is-directory");
    fs::create_dir_all(&fail_env).unwrap();
    let fail_log = temp.path().join("security-fail.log");
    let failed = Command::new("bash")
        .arg(&prepare)
        .env("PATH", &path_env)
        .env("RUNNER_TEMP", &runner_temp)
        .env("GITHUB_ENV", &fail_env)
        .env("MACOS_SIGNING_P12_BASE64", &p12_base64)
        .env("MACOS_SIGNING_P12_PASSWORD", "p12 password with spaces")
        .env("MOCK_SECURITY_LOG", &fail_log)
        .env("MOCK_ORIG_ONE", "Path With Spaces/one.keychain-db")
        .env("MOCK_ORIG_TWO", "Path With Spaces/two.keychain-db")
        .env("MOCK_CERT_SHA1", cert_sha1)
        .output()
        .expect("run failing prepare keychain");
    assert!(!failed.status.success());
    assert!(
        String::from_utf8_lossy(&failed.stderr)
            .contains("failed to write macOS signing variables to GITHUB_ENV")
    );
    assert_eq!(
        fs::read_dir(&runner_temp).unwrap().count(),
        0,
        "失败后必须删除临时 keychain 与目录"
    );
    let fail_calls = parse_mock_security_calls(&fs::read_to_string(&fail_log).unwrap());
    let mutations: Vec<&Vec<String>> = fail_calls
        .iter()
        .filter(|call| {
            call.first().map(String::as_str) == Some("list-keychains")
                && call.iter().any(|arg| arg == "-s")
        })
        .collect();
    assert_eq!(mutations.len(), 2, "失败路径必须执行追加后再恢复原始列表");
    let fail_restore: Vec<&str> = mutations[1].iter().skip(1).map(String::as_str).collect();
    assert_eq!(
        fail_restore,
        vec![
            "-d",
            "user",
            "-s",
            "Path With Spaces/one.keychain-db",
            "Path With Spaces/two.keychain-db"
        ]
    );
    assert!(
        fail_calls
            .iter()
            .any(|call| { call.first().map(String::as_str) == Some("delete-keychain") })
    );

    // 导入阶段失败时尚未修改 search list，不得执行无意义的 restore，但仍要删除临时 keychain/目录。
    let import_log = temp.path().join("security-import-fail.log");
    let failed_import = Command::new("bash")
        .arg(&prepare)
        .env("PATH", &path_env)
        .env("RUNNER_TEMP", &runner_temp)
        .env("GITHUB_ENV", &github_env)
        .env("MACOS_SIGNING_P12_BASE64", &p12_base64)
        .env("MACOS_SIGNING_P12_PASSWORD", "p12 password with spaces")
        .env("MOCK_SECURITY_LOG", &import_log)
        .env("MOCK_ORIG_ONE", orig_one)
        .env("MOCK_ORIG_TWO", orig_two)
        .env("MOCK_CERT_SHA1", cert_sha1)
        .env("MOCK_FAIL_COMMAND", "import")
        .output()
        .expect("run import-failing prepare keychain");
    assert!(!failed_import.status.success());
    assert_eq!(fs::read_dir(&runner_temp).unwrap().count(), 0);
    let import_calls = parse_mock_security_calls(&fs::read_to_string(&import_log).unwrap());
    assert!(!import_calls.iter().any(|call| {
        call.first().map(String::as_str) == Some("list-keychains")
            && call.iter().any(|arg| arg == "-s")
    }));
    assert!(
        import_calls
            .iter()
            .any(|call| call.first().map(String::as_str) == Some("delete-keychain"))
    );
}
