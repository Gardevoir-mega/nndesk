#!/usr/bin/env bash
# @author kongweiguang
# 将 GitHub Actions Secret 中的 macOS 自签名代码签名证书导入独立临时 keychain，
# 导出稳定签名身份与证书 SHA-1 供打包和 smoke 脚本校验，避免污染 runner 默认钥匙串。

set -euo pipefail

P12_BASE64="${MACOS_SIGNING_P12_BASE64:-}"
P12_PASSWORD="${MACOS_SIGNING_P12_PASSWORD:-}"
CERT_CN="${MACOS_SIGNING_CERT_CN:-nnDesk Release Signing}"

[[ "$(uname -s)" == "Darwin" ]] || {
    echo "macOS signing keychain setup must run on macOS" >&2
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
KEYCHAIN_PASSWORD="$(openssl rand -hex 24)"

# 仅在失败退出时自动删除已创建的临时 keychain；成功路径交由 workflow 的 always() 清理步骤处理。
cleanup_on_error() {
    local status=$?
    rm -f "$P12_FILE" 2>/dev/null || true
    if [[ $status -ne 0 ]]; then
        security delete-keychain "$KEYCHAIN" >/dev/null 2>&1 || true
        rm -rf "$SIGN_ROOT"
    fi
}
trap cleanup_on_error EXIT

printf '%s' "$P12_BASE64" | tr -d '\r\n ' | base64 -D > "$P12_FILE"
chmod 600 "$P12_FILE"

security create-keychain -p "$KEYCHAIN_PASSWORD" "$KEYCHAIN"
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

if [[ -n "${GITHUB_ENV:-}" ]]; then
    {
        printf 'MACOS_SIGNING_KEYCHAIN=%s\n' "$KEYCHAIN"
        printf 'MACOS_SIGNING_KEYCHAIN_DIR=%s\n' "$SIGN_ROOT"
        printf 'MACOS_SIGNING_IDENTITY=%s\n' "$CERT_SHA1"
        printf 'MACOS_SIGNING_CERT_SHA1=%s\n' "$CERT_SHA1"
    } >> "$GITHUB_ENV"
fi

echo "macOS signing identity ready: CN=$CERT_CN SHA-1=$CERT_SHA1"
