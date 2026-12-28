#!/usr/bin/env bash
# @author kongweiguang
# 删除 prepare-macos-signing-keychain.sh 创建的临时 macOS 签名 keychain，
# 并先按 NUL 分隔备份恢复 prepare 修改前的用户 keychain search list；
# 可在 CI 的 always() 清理步骤或本地 `source env.sh` 后调用，重复执行安全幂等。

set -euo pipefail

KEYCHAIN="${MACOS_SIGNING_KEYCHAIN:-}"
SIGN_ROOT="${MACOS_SIGNING_KEYCHAIN_DIR:-}"

if [[ -z "$SIGN_ROOT" && -z "$KEYCHAIN" ]]; then
    exit 0
fi

restore_failed=0
if [[ -n "$SIGN_ROOT" ]]; then
    SEARCH_LIST_MARKER="$SIGN_ROOT/search-list-modified"
    ORIGINAL_SEARCH_LIST="$SIGN_ROOT/original-search-list.nul"
    if [[ -f "$SEARCH_LIST_MARKER" ]]; then
        if [[ ! -f "$ORIGINAL_SEARCH_LIST" ]]; then
            echo "cannot restore macOS keychain search list: backup file is missing: $ORIGINAL_SEARCH_LIST" >&2
            restore_failed=1
        else
            ORIGINAL_KEYCHAINS=()
            while IFS= read -r -d '' item || [[ -n "$item" ]]; do
                ORIGINAL_KEYCHAINS+=("$item")
            done < "$ORIGINAL_SEARCH_LIST"
            if [[ ${#ORIGINAL_KEYCHAINS[@]} -eq 0 ]]; then
                echo "cannot restore macOS keychain search list: backup file is empty" >&2
                restore_failed=1
            elif security list-keychains -d user -s "${ORIGINAL_KEYCHAINS[@]}" >/dev/null; then
                rm -f "$SEARCH_LIST_MARKER"
            else
                echo "failed to restore original macOS keychain search list" >&2
                restore_failed=1
            fi
        fi
    fi
fi

if [[ $restore_failed -ne 0 ]]; then
    # 恢复失败时保留 keychain 与备份目录，避免 search list 指向已被删除的临时钥匙串。
    echo "temporary macOS signing keychain retained for manual recovery: ${KEYCHAIN:-$SIGN_ROOT}" >&2
    exit 1
fi

if [[ -n "$KEYCHAIN" ]]; then
    security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
fi
if [[ -n "$SIGN_ROOT" && -d "$SIGN_ROOT" ]]; then
    rm -rf -- "$SIGN_ROOT"
fi
