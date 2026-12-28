#!/usr/bin/env bash
# @author kongweiguang
# 独立校验 macOS 代码签名证书产物：P12 解析与密码、证书有效性、私钥匹配、Code Signing EKU、SHA-1 与到期时间。

set -euo pipefail

OUT_DIR="macos-signing"
TEMP_DIR=""

# 输出独立证书校验脚本的用法。
usage() {
    cat <<'EOF'
Usage: bash scripts/verify-macos-signing-cert.sh [--out-dir DIR]

Verifies p12 parsing/password, certificate validity, private key match,
Code Signing EKU, SHA-1 fingerprint consistency and expiry metadata.
EOF
}

# 解析命令行参数，仅支持指定产物目录与帮助。
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out-dir)
                [[ $# -ge 2 ]] || { echo "--out-dir requires a value" >&2; exit 2; }
                OUT_DIR="$2"
                shift 2
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            *)
                echo "unknown argument: $1" >&2
                usage >&2
                exit 2
                ;;
        esac
    done
}

# 统一校验失败出口，输出明确原因并以非零状态退出。
fail() {
    echo "certificate verification failed: $*" >&2
    exit 1
}

# 清理校验过程中产生的临时文件。
cleanup_temp() {
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -rf "$TEMP_DIR"
    fi
}

# 从证书文件读取冒号分隔的大写 SHA-1 指纹。
read_cert_sha1() {
    local cert_file="$1"
    local line
    line="$(openssl x509 -in "$cert_file" -noout -fingerprint -sha1)"
    printf '%s' "${line#*=}" | tr '[:lower:]' '[:upper:]' | tr -d ' \r\n'
}

# 从 cert-info.txt 读取指定键的值，用于与真实证书元数据交叉核对。
read_info_value() {
    local info_file="$1"
    local key="$2"
    sed -n "s/^${key}=//p" "$info_file" | head -n 1
}

# 从 P12 提取证书或私钥，兼容 OpenSSL 3/4 可能需要显式加载 legacy provider 的 3DES 组合。
extract_from_p12() {
    local p12_file="$1"
    local password="$2"
    local mode="$3"
    local output_file="$4"

    if ( export P12_PASSWORD="$password"; \
        openssl pkcs12 -in "$p12_file" -passin env:P12_PASSWORD $mode -out "$output_file" >/dev/null 2>&1 ); then
        return 0
    fi
    if openssl pkcs12 -help 2>&1 | grep -q -- '-legacy'; then
        if ( export P12_PASSWORD="$password"; \
            openssl pkcs12 -legacy -in "$p12_file" -passin env:P12_PASSWORD $mode -out "$output_file" >/dev/null 2>&1 ); then
            return 0
        fi
    fi
    return 1
}

# 主流程：逐项验证 P12、证书、私钥、EKU、指纹与到期时间的一致性。
main() {
    local crt p12 p12_password_file p12_base64_file cert_info_file key_file
    local p12_password base64_value info_cn info_fp info_not_after
    local cert_fp p12_cert_fp subject_text cert_text end_line actual_not_after

    parse_args "$@"
    command -v openssl >/dev/null 2>&1 || fail "openssl is required"
    [[ -d "$OUT_DIR" ]] || fail "output directory does not exist: $OUT_DIR"

    crt="$OUT_DIR/nndesk-macos-signing.crt"
    p12="$OUT_DIR/nndesk-macos-signing.p12"
    p12_password_file="$OUT_DIR/p12-password.txt"
    p12_base64_file="$OUT_DIR/p12-base64.txt"
    cert_info_file="$OUT_DIR/cert-info.txt"
    key_file="$OUT_DIR/nndesk-macos-signing.key"

    for required in "$crt" "$p12" "$p12_password_file" "$p12_base64_file" "$cert_info_file"; do
        [[ -s "$required" ]] || fail "missing or empty required file: $required"
    done

    TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nndesk-verify-cert.XXXXXX")"
    trap cleanup_temp EXIT
    chmod 700 "$TEMP_DIR"

    p12_password="$(printf '%s' "$(cat "$p12_password_file")" | tr -d '\r\n')"
    [[ -n "$p12_password" ]] || fail "p12-password.txt is empty"

    base64_value="$(printf '%s' "$(cat "$p12_base64_file")" | tr -d '[:space:]')"
    [[ -n "$base64_value" ]] || fail "p12-base64.txt is empty"
    if [[ ! "$base64_value" =~ ^[A-Za-z0-9+/]+={0,2}$ ]] || [[ $(( ${#base64_value} % 4 )) -ne 0 ]]; then
        fail "p12-base64.txt does not contain valid Base64"
    fi
    if ! printf '%s' "$base64_value" > "$TEMP_DIR/p12-base64.norm"; then
        fail "failed to prepare Base64 validation input"
    fi
    openssl base64 -d -A -in "$TEMP_DIR/p12-base64.norm" -out "$TEMP_DIR/p12-from-base64" \
        || fail "failed to decode p12-base64.txt"
    cmp -s "$p12" "$TEMP_DIR/p12-from-base64" \
        || fail "p12-base64.txt does not decode to the exact bytes of nndesk-macos-signing.p12"

    if ! extract_from_p12 "$p12" "$p12_password" "-nocerts -nodes" "$TEMP_DIR/p12.key"; then
        fail "P12 cannot be parsed or p12-password.txt is incorrect"
    fi
    if ! extract_from_p12 "$p12" "$p12_password" "-clcerts -nokeys" "$TEMP_DIR/p12.crt"; then
        fail "P12 does not contain a readable certificate bag"
    fi
    [[ -s "$TEMP_DIR/p12.key" && -s "$TEMP_DIR/p12.crt" ]] || fail "P12 is missing certificate or private key"

    openssl x509 -in "$crt" -noout -pubkey > "$TEMP_DIR/crt.pub"
    openssl x509 -in "$TEMP_DIR/p12.crt" -noout -pubkey > "$TEMP_DIR/p12-cert.pub"
    openssl pkey -in "$TEMP_DIR/p12.key" -pubout > "$TEMP_DIR/p12-key.pub"
    cmp -s "$TEMP_DIR/crt.pub" "$TEMP_DIR/p12-cert.pub" \
        || fail "P12 certificate does not match nndesk-macos-signing.crt"
    cmp -s "$TEMP_DIR/p12-cert.pub" "$TEMP_DIR/p12-key.pub" \
        || fail "P12 private key does not match the certificate public key"

    if [[ -f "$key_file" ]]; then
        openssl pkey -in "$key_file" -pubout > "$TEMP_DIR/pem-key.pub"
        cmp -s "$TEMP_DIR/pem-key.pub" "$TEMP_DIR/p12-key.pub" \
            || fail "nndesk-macos-signing.key does not match the certificate private key"
    fi

    cert_fp="$(read_cert_sha1 "$crt")"
    p12_cert_fp="$(read_cert_sha1 "$TEMP_DIR/p12.crt")"
    [[ "$cert_fp" == "$p12_cert_fp" ]] || fail "certificate SHA-1 differs between .crt and .p12"
    [[ "$cert_fp" =~ ^([0-9A-F]{2}:){19}[0-9A-F]{2}$ ]] || fail "unexpected SHA-1 fingerprint format: $cert_fp"

    info_cn="$(read_info_value "$cert_info_file" "COMMON_NAME")"
    info_fp="$(read_info_value "$cert_info_file" "SHA1_FINGERPRINT" | tr '[:lower:]' '[:upper:]')"
    info_not_after="$(read_info_value "$cert_info_file" "NOT_AFTER")"
    [[ -n "$info_cn" ]] || fail "cert-info.txt is missing COMMON_NAME"
    [[ -n "$info_fp" ]] || fail "cert-info.txt is missing SHA1_FINGERPRINT"
    [[ -n "$info_not_after" ]] || fail "cert-info.txt is missing NOT_AFTER"
    [[ "$info_fp" == "$cert_fp" ]] || fail "certificate SHA-1 fingerprint does not match cert-info.txt"

    subject_text="$(openssl x509 -in "$crt" -noout -subject)"
    if ! printf '%s\n' "$subject_text" | grep -F "CN=$info_cn" >/dev/null; then
        fail "certificate subject does not contain expected CN: $info_cn"
    fi

    cert_text="$(openssl x509 -in "$crt" -noout -text)"
    if ! printf '%s\n' "$cert_text" | grep -E "Code Signing|1\.3\.6\.1\.5\.5\.7\.3\.3" >/dev/null; then
        fail "certificate is missing Code Signing extendedKeyUsage"
    fi
    if ! printf '%s\n' "$cert_text" | grep -E "Signature Algorithm: (sha256WithRSAEncryption|ecdsa-with-SHA256)" >/dev/null; then
        fail "certificate is not signed with a SHA-256 signature algorithm"
    fi
    if ! printf '%s\n' "$cert_text" | grep -E "CA:FALSE" >/dev/null; then
        fail "certificate basicConstraints must be CA:FALSE"
    fi
    openssl x509 -in "$crt" -noout -checkend 0 >/dev/null \
        || fail "certificate is expired or not yet valid"

    end_line="$(openssl x509 -in "$crt" -noout -enddate)"
    actual_not_after="${end_line#notAfter=}"
    [[ "$actual_not_after" == "$info_not_after" ]] \
        || fail "cert-info.txt NOT_AFTER ('$info_not_after') does not match certificate ('$actual_not_after')"

    echo "COMMON_NAME=$info_cn"
    echo "SHA1_FINGERPRINT=$cert_fp"
    echo "NOT_AFTER=$actual_not_after"
    echo "CODE_SIGNING_EKU=present"
    echo "CERTIFICATE_VALID=yes"
    echo "P12_PARSE_AND_PASSWORD=ok"
    echo "PRIVATE_KEY_MATCH=ok"
    echo "P12_BASE64_MATCH=ok"
    if [[ -f "$key_file" ]]; then
        echo "PEM_PRIVATE_KEY_MATCH=ok"
    else
        echo "PEM_PRIVATE_KEY=absent (PowerShell variant does not export a separate .key file)"
    fi
    echo "CERTIFICATE_VERIFICATION=PASS"
}

main "$@"
