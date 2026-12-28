#!/usr/bin/env bash
# @author kongweiguang
# 从 GitHub Secrets 恢复 macOS 代码签名 P12，导入独立临时 Keychain 并安全追加到用户 Search List。

set -euo pipefail

DEFAULT_COMMON_NAME="nnDesk Release Signing"
P12_FILE=""
KEYCHAIN_PATH=""
KEYCHAIN_CREATED=0
SEARCH_LIST_MODIFIED=0
WORK_DIR=""
ORIGINAL_LIST=""
FINISHED=0

# 输出脚本环境变量要求与清理说明。
usage() {
    cat <<'EOF'
Usage: MACOS_SIGNING_P12_BASE64=... MACOS_SIGNING_P12_PASSWORD=... \
  [MACOS_SIGNING_CERT_CN="nnDesk Release Signing"] \
  bash scripts/prepare-macos-signing-keychain.sh

Creates an isolated temporary Keychain, imports the P12 certificate and private key,
backs up the original user keychain search list as NUL-separated entries, appends
the temporary keychain, and exports MACOS_SIGNING_* variables for packaging.
EOF
}

# 将 security list-keychains 的逐行带引号输出解析为 NUL 分隔文件，保留路径中的空格与特殊字符。
parse_search_list_to_nul() {
    local raw_file="$1"
    local out_file="$2"
    local line
    : > "$out_file"
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [[ -n "$line" ]] || continue
        if [[ "$line" == \"*\" ]]; then
            line="${line#\"}"
            line="${line%\"}"
            line="${line//\\\"/\"}"
            line="${line//\\\\/\\}"
        fi
        printf '%s\0' "$line" >> "$out_file"
    done < "$raw_file"
}

# 按原始顺序与路径恢复用户 Keychain Search List，避免仅删除临时 Keychain 留下失效条目。
restore_search_list_from_file() {
    local source_file="$1"
    local entries=()
    local entry
    [[ -f "$source_file" ]] || return 1
    while IFS= read -r -d '' entry; do
        entries+=("$entry")
    done < "$source_file" || true

    if [[ ${#entries[@]} -eq 0 ]]; then
        security list-keychains -d user -s >/dev/null 2>&1 || return 1
        return 0
    fi
    security list-keychains -d user -s "${entries[@]}"
}

# 失败或异常退出时恢复原始 Search List、删除临时 Keychain 与全部临时敏感文件。
cleanup_on_exit() {
    local status=$?
    trap - EXIT
    if [[ "$FINISHED" -ne 1 ]]; then
        if [[ "$SEARCH_LIST_MODIFIED" -eq 1 && -n "$ORIGINAL_LIST" && -f "$ORIGINAL_LIST" ]]; then
            if ! restore_search_list_from_file "$ORIGINAL_LIST"; then
                echo "warning: failed to restore original keychain search list during failure cleanup" >&2
            fi
        fi
        if [[ "$KEYCHAIN_CREATED" -eq 1 && -n "$KEYCHAIN_PATH" && -f "$KEYCHAIN_PATH" ]]; then
            security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || true
        fi
        if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
            rm -rf "$WORK_DIR" || true
        fi
    fi
    exit "$status"
}

# 将字符串安全转义为单引号 shell 字面量，用于写入可供 source 的 env.sh。
shell_quote() {
    local value="$1"
    printf "'%s'" "$(printf '%s' "$value" | sed "s/'/'\\\\''/g")"
}

# 写入本地可直接 source 的环境变量文件，并根据 GITHUB_ENV 向后续 Actions 步骤传递非密码变量。
export_environment() {
    local env_file="$WORK_DIR/env.sh"
    local cert_cn="$1"
    local cert_sha1="$2"
    {
        printf 'export MACOS_SIGNING_KEYCHAIN_DIR=%s\n' "$(shell_quote "$WORK_DIR")"
        printf 'export MACOS_SIGNING_KEYCHAIN_PATH=%s\n' "$(shell_quote "$KEYCHAIN_PATH")"
        printf 'export MACOS_SIGNING_CERT_CN=%s\n' "$(shell_quote "$cert_cn")"
        printf 'export MACOS_SIGNING_CERT_SHA1=%s\n' "$(shell_quote "$cert_sha1")"
    } > "$env_file"
    chmod 600 "$env_file"

    if [[ -n "${GITHUB_ENV:-}" ]]; then
        {
            printf 'MACOS_SIGNING_KEYCHAIN_DIR=%s\n' "$WORK_DIR"
            printf 'MACOS_SIGNING_KEYCHAIN_PATH=%s\n' "$KEYCHAIN_PATH"
            printf 'MACOS_SIGNING_CERT_CN=%s\n' "$cert_cn"
            printf 'MACOS_SIGNING_CERT_SHA1=%s\n' "$cert_sha1"
        } >> "$GITHUB_ENV"
    fi
}

# 主流程：校验 Secrets、创建临时 Keychain、导入证书、备份并追加 Search List。
main() {
    local raw_base64 base64_value p12_password cert_cn
    local keychain_password decoded_success cert_output cert_sha1 identities
    local raw_list_file entry
    local append_entries

    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        usage
        exit 0
    fi
    if [[ $# -gt 0 ]]; then
        echo "unexpected argument: $1" >&2
        exit 2
    fi

    [[ "$(uname -s)" == "Darwin" ]] || {
        echo "prepare-macos-signing-keychain.sh must run on macOS" >&2
        exit 1
    }
    command -v security >/dev/null 2>&1 || {
        echo "macOS security tool is not available" >&2
        exit 1
    }
    command -v base64 >/dev/null 2>&1 || {
        echo "base64 tool is not available" >&2
        exit 1
    }
    command -v openssl >/dev/null 2>&1 || {
        echo "openssl is required to generate temporary keychain password" >&2
        exit 1
    }

    raw_base64="${MACOS_SIGNING_P12_BASE64:-}"
    p12_password="$(printf '%s' "${MACOS_SIGNING_P12_PASSWORD:-}" | tr -d '\r\n')"
    cert_cn="${MACOS_SIGNING_CERT_CN:-$DEFAULT_COMMON_NAME}"

    [[ -n "$raw_base64" ]] || {
        echo "MACOS_SIGNING_P12_BASE64 is missing or empty" >&2
        exit 1
    }
    [[ -n "$p12_password" ]] || {
        echo "MACOS_SIGNING_P12_PASSWORD is missing or empty" >&2
        exit 1
    }
    [[ -n "$cert_cn" ]] || {
        echo "MACOS_SIGNING_CERT_CN must not be empty" >&2
        exit 1
    }
    case "$cert_cn" in
        *$'\n'*|*$'\r'*)
            echo "MACOS_SIGNING_CERT_CN must not contain newline characters" >&2
            exit 1
            ;;
    esac

    base64_value="$(printf '%s' "$raw_base64" | tr -d '[:space:]')"
    [[ -n "$base64_value" ]] || {
        echo "MACOS_SIGNING_P12_BASE64 is empty after removing whitespace" >&2
        exit 1
    }
    if [[ ! "$base64_value" =~ ^[A-Za-z0-9+/]+={0,2}$ ]]; then
        echo "MACOS_SIGNING_P12_BASE64 contains invalid Base64 characters" >&2
        exit 1
    fi
    if [[ $(( ${#base64_value} % 4 )) -ne 0 ]]; then
        echo "MACOS_SIGNING_P12_BASE64 length is not a valid Base64 block" >&2
        exit 1
    fi

    umask 077
    local temp_root="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
    mkdir -p "$temp_root"
    WORK_DIR="$(mktemp -d "${temp_root%/}/nndesk-macos-signing.XXXXXX")"
    chmod 700 "$WORK_DIR"
    trap cleanup_on_exit EXIT

    P12_FILE="$WORK_DIR/signing.p12"
    decoded_success=0
    if printf '%s' "$base64_value" | base64 -D > "$P12_FILE" 2>/dev/null; then
        decoded_success=1
    elif printf '%s' "$base64_value" | base64 -d > "$P12_FILE" 2>/dev/null; then
        decoded_success=1
    fi
    if [[ "$decoded_success" -ne 1 || ! -s "$P12_FILE" ]]; then
        echo "failed to decode MACOS_SIGNING_P12_BASE64 into PKCS#12 data" >&2
        exit 1
    fi
    chmod 600 "$P12_FILE"

    keychain_password="$(openssl rand -hex 24)"
    [[ ${#keychain_password} -eq 48 && "$keychain_password" != *[!0-9a-f]* ]] || {
        echo "failed to generate random temporary keychain password" >&2
        exit 1
    }

    # 在导入证书与修改 Search List 之前，先按 NUL 分隔格式完整备份原始用户 Keychain Search List。
    ORIGINAL_LIST="$WORK_DIR/original-search-list.nul"
    raw_list_file="$WORK_DIR/.list-keychains.raw"
    append_entries=()
    security list-keychains -d user > "$raw_list_file"
    parse_search_list_to_nul "$raw_list_file" "$ORIGINAL_LIST"
    rm -f "$raw_list_file"
    while IFS= read -r -d '' entry; do
        append_entries+=("$entry")
    done < "$ORIGINAL_LIST" || true

    KEYCHAIN_PATH="$WORK_DIR/nndesk-signing.keychain-db"
    security create-keychain -p "$keychain_password" "$KEYCHAIN_PATH"
    KEYCHAIN_CREATED=1
    security set-keychain-settings -lut 21600 "$KEYCHAIN_PATH"
    security unlock-keychain -p "$keychain_password" "$KEYCHAIN_PATH"

    # 使用 -A 仅作用于本次隔离临时 Keychain，确保无人值守 runner 不会弹出钥匙串授权对话框。
    security import "$P12_FILE" -k "$KEYCHAIN_PATH" -P "$p12_password" \
        -A -T /usr/bin/codesign -T /usr/bin/security >/dev/null
    security set-key-partition-list -S apple-tool:,apple:,codesign: -s \
        -k "$keychain_password" "$KEYCHAIN_PATH" >/dev/null
    security unlock-keychain -p "$keychain_password" "$KEYCHAIN_PATH"
    rm -f "$P12_FILE"

    cert_output="$(security find-certificate -c "$cert_cn" -a -Z "$KEYCHAIN_PATH" 2>/dev/null || true)"
    cert_sha1="$(printf '%s\n' "$cert_output" | sed -n 's/.*SHA-1 hash: *//p' | head -n 1 | tr -d ' \r\n' | tr '[:lower:]' '[:upper:]')"
    if [[ ${#cert_sha1} -ne 40 || "$cert_sha1" == *[!0-9A-F]* ]]; then
        echo "failed to locate imported certificate with common name '$cert_cn' in temporary keychain" >&2
        exit 1
    fi
    identities="$(security find-identity -p codesigning "$KEYCHAIN_PATH" 2>/dev/null || true)"
    if ! printf '%s\n' "$identities" | grep -q "$cert_sha1"; then
        echo "imported certificate is not available as a code signing identity in temporary keychain" >&2
        exit 1
    fi

    SEARCH_LIST_MODIFIED=1
    if [[ ${#append_entries[@]} -gt 0 ]]; then
        security list-keychains -d user -s "${append_entries[@]}" "$KEYCHAIN_PATH"
    else
        security list-keychains -d user -s "$KEYCHAIN_PATH"
    fi

    export_environment "$cert_cn" "$cert_sha1"

    FINISHED=1
    echo "Imported macOS signing certificate into temporary keychain."
    echo "  MACOS_SIGNING_KEYCHAIN_DIR=$WORK_DIR"
    echo "  MACOS_SIGNING_CERT_CN=$cert_cn"
    echo "  MACOS_SIGNING_CERT_SHA1=$cert_sha1"
    echo "Local usage: source \"$WORK_DIR/env.sh\""
    echo "After packaging: bash scripts/cleanup-macos-signing-keychain.sh"
}

main "$@"
