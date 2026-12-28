#!/usr/bin/env bash
# @author kongweiguang
# 将 GitHub Actions Secret 中的 macOS 自签名代码签名证书导入独立临时 keychain，
# 把临时 keychain 追加到当前用户 search list 并导出稳定签名身份与证书 SHA-1；
# 原始 search list 以 NUL 分隔精确保存在临时目录，供失败回滚与 cleanup 脚本逐项还原，
# 避免无引号命令替换拆分含空格路径或永久污染本地钥匙串搜索列表。

set -euo pipefail
umask 077

P12_BASE64="${MACOS_SIGNING_P12_BASE64:-}"
P12_PASSWORD="${MACOS_SIGNING_P12_PASSWORD:-}"
CERT_CN="${MACOS_SIGNING_CERT_CN:-nnDesk Release Signing}"

[[ "$(uname -s)" == "Darwin" ]] || {
    echo "macOS signing keychain setup must run on macOS" >&2
    exit 1
}
command -v security >/dev/null 2>&1 || {
    echo "security command is required to prepare the macOS signing keychain" >&2
    exit 1
}
command -v openssl >/dev/null 2>&1 || {
    echo "openssl is required to decode the macOS signing certificate" >&2
    exit 1
}
[[ -n "$P12_BASE64" ]] || {
    echo "MACOS_SIGNING_P12_BASE64 is missing or empty; configure the macOS signing certificate GitHub Actions secret" >&2
    exit 1
}
[[ -n "$P12_PASSWORD" ]] || {
    echo "MACOS_SIGNING_P12_PASSWORD is missing or empty; configure the macOS signing certificate password GitHub Actions secret" >&2
    exit 1
}

TEMP_ROOT="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
SIGN_ROOT="$(mktemp -d "$TEMP_ROOT/nndesk-macos-signing.XXXXXX")"
chmod 700 "$SIGN_ROOT"
KEYCHAIN="$SIGN_ROOT/nndesk-macos-signing.keychain-db"
P12_FILE="$SIGN_ROOT/nndesk-macos-signing.p12"
RAW_SEARCH_LIST="$SIGN_ROOT/original-search-list.raw"
ORIGINAL_SEARCH_LIST="$SIGN_ROOT/original-search-list.nul"
SEARCH_LIST_MARKER="$SIGN_ROOT/search-list-modified"
KEYCHAIN_PASSWORD="$(openssl rand -hex 24)"
KEYCHAIN_CREATED=0
SETUP_COMPLETE=0

# 按 NUL 分隔备份精确恢复原始用户 keychain search list；任一路径均作为独立参数传递，
# 绝不使用未加引号的命令替换展开，从而保留空格并避免 glob 误展开。
restore_search_list_if_needed() {
    [[ -f "$SEARCH_LIST_MARKER" ]] || return 0
    if [[ ! -f "$ORIGINAL_SEARCH_LIST" ]]; then
        echo "cannot restore macOS keychain search list: backup file is missing" >&2
        return 1
    fi
    local item
    local restored=()
    while IFS= read -r -d '' item || [[ -n "$item" ]]; do
        restored+=("$item")
    done < "$ORIGINAL_SEARCH_LIST"
    if [[ ${#restored[@]} -eq 0 ]]; then
        echo "cannot restore macOS keychain search list: original list is empty" >&2
        return 1
    fi
    if ! security list-keychains -d user -s "${restored[@]}" >/dev/null; then
        echo "failed to restore original macOS keychain search list" >&2
        return 1
    fi
    rm -f "$SEARCH_LIST_MARKER"
}

# 解析 `security list-keychains -d user` 的逐行带引号输出：每行仅去掉首尾空白与外层引号，
# 保留路径中的空格、括号等字符，并以 NUL 分隔写入备份文件，避免路径被 word splitting 拆碎。
capture_original_search_list() {
    if ! security list-keychains -d user > "$RAW_SEARCH_LIST"; then
        echo "failed to read current macOS user keychain search list" >&2
        return 1
    fi
    local line item
    local original=()
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line#"${line%%[![:space:]]*}"}"
        line="${line%"${line##*[![:space:]]}"}"
        [[ -n "$line" ]] || continue
        if [[ "$line" == \"*\" && ${#line} -ge 2 ]]; then
            line="${line:1:${#line}-2}"
        fi
        [[ -n "$line" ]] || continue
        original+=("$line")
    done < "$RAW_SEARCH_LIST"
    if [[ ${#original[@]} -eq 0 ]]; then
        echo "current macOS user keychain search list is empty; refusing to modify it" >&2
        return 1
    fi
    : > "$ORIGINAL_SEARCH_LIST"
    chmod 600 "$ORIGINAL_SEARCH_LIST"
    for item in "${original[@]}"; do
        printf '%s\0' "$item" >> "$ORIGINAL_SEARCH_LIST"
    done
    rm -f "$RAW_SEARCH_LIST"
    ORIGINAL_KEYCHAINS=("${original[@]}")
}

# 失败退出时恢复原始 search list（若已修改）、删除临时 keychain 与目录；
# 成功路径保留资源供打包使用，交由 cleanup-macos-signing-keychain.sh 统一恢复并清理。
cleanup_on_exit() {
    local status=$?
    local restore_failed=0
    trap - EXIT
    rm -f "$P12_FILE" 2>/dev/null || true
    if [[ "$SETUP_COMPLETE" != "1" || $status -ne 0 ]]; then
        if ! restore_search_list_if_needed; then
            restore_failed=1
        fi
        if [[ "$KEYCHAIN_CREATED" == "1" ]]; then
            security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
        fi
        if [[ $restore_failed -eq 0 ]]; then
            rm -rf "$SIGN_ROOT" 2>/dev/null || true
        else
            echo "temporary signing keychain retained at $SIGN_ROOT for manual search-list recovery" >&2
        fi
    fi
    exit "$status"
}
trap cleanup_on_exit EXIT

CLEAN_B64="$(printf '%s' "$P12_BASE64" | tr -d '\r\n ')"
[[ -n "$CLEAN_B64" ]] || {
    echo "MACOS_SIGNING_P12_BASE64 contains no Base64 data" >&2
    exit 1
}
if ! printf '%s' "$CLEAN_B64" | openssl base64 -d -A > "$P12_FILE"; then
    echo "MACOS_SIGNING_P12_BASE64 is not valid Base64" >&2
    exit 1
fi
chmod 600 "$P12_FILE"
[[ -s "$P12_FILE" ]] || {
    echo "MACOS_SIGNING_P12_BASE64 decoded to an empty file" >&2
    exit 1
}

security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
KEYCHAIN_CREATED=1
security set-keychain-settings -lut 21600 "$KEYCHAIN" >/dev/null
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
security import "$P12_FILE" -k "$KEYCHAIN" -P "$P12_PASSWORD" -T /usr/bin/codesign >/dev/null
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$KEYCHAIN" >/dev/null
rm -f "$P12_FILE"

CERT_INFO="$(security find-certificate -c "$CERT_CN" -Z "$KEYCHAIN")"
CERT_SHA1="$(printf '%s\n' "$CERT_INFO" | awk '/SHA-1 hash:/ { print $3; exit }')"
[[ "$CERT_SHA1" =~ ^[0-9A-Fa-f]{40}$ ]] || {
    echo "imported macOS signing certificate SHA-1 fingerprint could not be resolved for CN '$CERT_CN'" >&2
    exit 1
}
CERT_SHA1="$(printf '%s' "$CERT_SHA1" | tr '[:lower:]' '[:upper:]')"

# 先备份旧列表，再写标记并追加临时 keychain；标记先于修改落盘，确保中途失败也能还原。
capture_original_search_list
: > "$SEARCH_LIST_MARKER"
chmod 600 "$SEARCH_LIST_MARKER"
if ! security list-keychains -d user -s "$KEYCHAIN" "${ORIGINAL_KEYCHAINS[@]}" >/dev/null; then
    echo "failed to add temporary signing keychain to macOS user keychain search list" >&2
    exit 1
fi

if [[ -n "${GITHUB_ENV:-}" ]]; then
    # 先拼成单个字符串再用简单命令一次性写入：Bash 3.2 对 `{ ...; } >> file` 复合命令的
    # 重定向失败会错误返回 0，必须显式捕获简单命令的失败状态并在失败时回滚。
    GITHUB_ENV_CONTENT="MACOS_SIGNING_KEYCHAIN=$KEYCHAIN
MACOS_SIGNING_KEYCHAIN_DIR=$SIGN_ROOT
MACOS_SIGNING_IDENTITY=$CERT_SHA1
MACOS_SIGNING_CERT_SHA1=$CERT_SHA1
"
    if ! printf '%s' "$GITHUB_ENV_CONTENT" >> "$GITHUB_ENV"; then
        echo "failed to write macOS signing variables to GITHUB_ENV" >&2
        exit 1
    fi
else
    # 本地非 CI 模式下子进程无法向父 shell 回传变量：落盘可 source 的脚本并打印
    # 加载与清理（清理会同时还原 search list）命令，避免遗留无人管理的临时 keychain。
    ENV_FILE="$SIGN_ROOT/env.sh"
    printf -v ENV_CONTENT 'export MACOS_SIGNING_KEYCHAIN=%q\nexport MACOS_SIGNING_KEYCHAIN_DIR=%q\nexport MACOS_SIGNING_IDENTITY=%q\nexport MACOS_SIGNING_CERT_SHA1=%q\n' \
        "$KEYCHAIN" "$SIGN_ROOT" "$CERT_SHA1" "$CERT_SHA1"
    if ! printf '%s' "$ENV_CONTENT" > "$ENV_FILE"; then
        echo "failed to write local macOS signing environment file: $ENV_FILE" >&2
        exit 1
    fi
    chmod 600 "$ENV_FILE"
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    echo "GITHUB_ENV is not set (local run). Load variables in current shell before packaging:" >&2
    echo "  source \"$ENV_FILE\"" >&2
    echo "After packaging, restore the keychain search list and clean up the temporary keychain with:" >&2
    echo "  source \"$ENV_FILE\" && bash \"$SCRIPT_DIR/cleanup-macos-signing-keychain.sh\"" >&2
fi

SETUP_COMPLETE=1
echo "macOS signing identity ready: CN=$CERT_CN SHA-1=$CERT_SHA1"
