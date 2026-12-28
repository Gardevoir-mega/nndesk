#!/usr/bin/env bash
# @author kongweiguang
# 精确恢复 macOS 用户 Keychain Search List，并删除临时签名 Keychain 与全部临时敏感文件。

set -euo pipefail

KEYCHAIN_PATH=""
WORK_DIR=""
TEMP_RAW=""
TEMP_CUR=""

# 输出脚本用法与状态目录来源说明。
usage() {
    cat <<'EOF'
Usage: bash scripts/cleanup-macos-signing-keychain.sh [keychain-state-dir]

If no directory is supplied, MACOS_SIGNING_KEYCHAIN_DIR is used.
Restores the original user keychain search list (NUL-separated backup),
then deletes the temporary keychain and all temporary sensitive files.
EOF
}

# 将 security list-keychains 的逐行带引号输出解析为 NUL 分隔文件，与导入脚本保持同一解析规则。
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

# 按备份中的原始顺序与精确路径恢复用户 Search List。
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

# 无论恢复或删除步骤是否失败，都清理临时 Keychain 文件、临时目录与校验用临时文件。
cleanup_temp_state() {
    local status=$?
    trap - EXIT
    if [[ -n "$KEYCHAIN_PATH" && -e "$KEYCHAIN_PATH" ]]; then
        security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || rm -f "$KEYCHAIN_PATH" || true
    fi
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf "$WORK_DIR" || true
    fi
    if [[ -n "$TEMP_RAW" && -f "$TEMP_RAW" ]]; then
        rm -f "$TEMP_RAW" || true
    fi
    if [[ -n "$TEMP_CUR" && -f "$TEMP_CUR" ]]; then
        rm -f "$TEMP_CUR" || true
    fi
    exit "$status"
}

# 主流程：先恢复并精确校验 Search List，再删除临时 Keychain 与临时目录。
main() {
    local dir original_list temp_root

    if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
        usage
        exit 0
    fi
    if [[ $# -gt 1 ]]; then
        echo "unexpected argument count" >&2
        exit 2
    fi

    [[ "$(uname -s)" == "Darwin" ]] || {
        echo "cleanup-macos-signing-keychain.sh must run on macOS" >&2
        exit 1
    }

    dir="${1:-${MACOS_SIGNING_KEYCHAIN_DIR:-}}"
    if [[ -z "$dir" || ! -d "$dir" ]]; then
        echo "No temporary macOS signing keychain state directory to clean up."
        exit 0
    fi

    WORK_DIR="$dir"
    KEYCHAIN_PATH="$WORK_DIR/nndesk-signing.keychain-db"
    original_list="$WORK_DIR/original-search-list.nul"
    trap cleanup_temp_state EXIT

    if [[ ! -f "$original_list" ]]; then
        echo "missing original keychain search list backup: $original_list" >&2
        exit 1
    fi

    restore_search_list_from_file "$original_list" || {
        echo "failed to restore original keychain search list" >&2
        exit 1
    }

    temp_root="${TMPDIR:-/tmp}"
    TEMP_RAW="$(mktemp "${temp_root%/}/nndesk-cleanup-raw.XXXXXX")"
    TEMP_CUR="$(mktemp "${temp_root%/}/nndesk-cleanup-nul.XXXXXX")"
    security list-keychains -d user > "$TEMP_RAW"
    parse_search_list_to_nul "$TEMP_RAW" "$TEMP_CUR"
    if ! cmp -s "$original_list" "$TEMP_CUR"; then
        echo "restored keychain search list does not match the original backup" >&2
        exit 1
    fi

    if [[ -e "$KEYCHAIN_PATH" ]]; then
        security delete-keychain "$KEYCHAIN_PATH" >/dev/null 2>&1 || rm -f "$KEYCHAIN_PATH" || true
    fi
    echo "Restored original keychain search list and removed temporary macOS signing keychain."
}

main "$@"
