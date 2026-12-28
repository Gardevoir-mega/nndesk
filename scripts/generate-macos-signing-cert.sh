#!/usr/bin/env bash
# @author kongweiguang
# 离线生成 nnDesk 固定 macOS 代码签名自签证书与可导入 macOS Keychain 的 PKCS#12 文件。
# 仅依赖 OpenSSL，兼容 OpenSSL 3/4 与 macOS LibreSSL；不读取项目文件、不访问网络、不修改系统钥匙串。

set -euo pipefail

# 解析并校验命令行参数，默认输出到当前目录下的 macos-signing。
parse_args() {
    OUT_DIR="macos-signing"
    COMMON_NAME="nnDesk Release Signing"
    FORCE=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --out-dir)
                [[ $# -ge 2 ]] || { echo "--out-dir requires a value" >&2; exit 2; }
                OUT_DIR="$2"
                shift 2
                ;;
            --cn)
                [[ $# -ge 2 ]] || { echo "--cn requires a value" >&2; exit 2; }
                COMMON_NAME="$2"
                shift 2
                ;;
            --force|-f)
                FORCE=1
                shift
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

    [[ -n "$OUT_DIR" ]] || { echo "output directory must not be empty" >&2; exit 2; }
    [[ -n "$COMMON_NAME" ]] || { echo "common name must not be empty" >&2; exit 2; }
    case "$COMMON_NAME" in
        *$'\n'*|*$'\r'*)
            echo "common name must not contain newline characters" >&2
            exit 2
            ;;
    esac
}

# 输出脚本用法，明确覆盖保护与敏感文件提示。
usage() {
    cat <<'EOF'
Usage: generate-macos-signing-cert.sh [--out-dir DIR] [--cn COMMON_NAME] [--force]

Options:
  --out-dir DIR       Output directory (default: macos-signing)
  --cn COMMON_NAME    Certificate common name (default: nnDesk Release Signing)
  --force, -f         Re-generate even when certificate files already exist

Warning: re-generating the certificate changes the leaf SHA-1 fingerprint and
Designated Requirement; installed users may need to re-grant permissions.
Never commit *.key, *.p12, p12-password.txt or p12-base64.txt to Git.
EOF
}

# 在隔离暂存目录生成全部证书产物，全部校验通过后才提交，避免留下新旧混合文件。
generate_into_stage() {
    local stage="$1"
    local key_file="$stage/nndesk-macos-signing.key"
    local crt_file="$stage/nndesk-macos-signing.crt"
    local p12_file="$stage/nndesk-macos-signing.p12"
    local config_file="$stage/openssl.cnf"
    local serial
    local p12_password
    local fp_line fp_value
    local not_after_line not_after
    local cert_pub key_pub

    serial="0$(openssl rand -hex 15)"
    p12_password="$(openssl rand -hex 24)"
    [[ ${#p12_password} -eq 48 && "$p12_password" != *[!0-9a-f]* ]] || {
        echo "failed to generate strong random PKCS#12 password" >&2
        exit 1
    }

    cat > "$config_file" <<EOF
[ req ]
distinguished_name = req_dn
x509_extensions = req_v3
prompt = no

[ req_dn ]
CN = $COMMON_NAME

[ req_v3 ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,nonRepudiation
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

    # 使用 4096 位 RSA 与 SHA-256 自签，Code Signing EKU 满足 macOS codesign 身份要求。
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$key_file" >/dev/null 2>&1
    chmod 600 "$key_file"
    openssl req -x509 -new -key "$key_file" -sha256 -days 36500 \
        -config "$config_file" -set_serial "0x$serial" -out "$crt_file" >/dev/null 2>&1
    chmod 600 "$crt_file"

    write_compatible_p12 "$stage" "$key_file" "$crt_file" "$p12_file" "$p12_password"

    # 记录 cert-info.txt：CN、SHA-1 指纹与与 openssl x509 -enddate 完全一致的 GMT 到期时间。
    fp_line="$(openssl x509 -in "$crt_file" -noout -fingerprint -sha1)"
    fp_value="$(printf '%s' "${fp_line#*=}" | tr '[:lower:]' '[:upper:]' | tr -d ' ')"
    [[ ${#fp_value} -eq 59 && "$fp_value" == *:* ]] || {
        echo "failed to parse generated certificate SHA-1 fingerprint" >&2
        exit 1
    }
    not_after_line="$(openssl x509 -in "$crt_file" -noout -enddate)"
    not_after="${not_after_line#notAfter=}"
    [[ -n "$not_after" && "$not_after" != "$not_after_line" ]] || {
        echo "failed to parse generated certificate expiry time" >&2
        exit 1
    }

    {
        printf 'COMMON_NAME=%s\n' "$COMMON_NAME"
        printf 'SHA1_FINGERPRINT=%s\n' "$fp_value"
        printf 'NOT_AFTER=%s\n' "$not_after"
    } > "$stage/cert-info.txt"
    chmod 600 "$stage/cert-info.txt"

    printf '%s' "$p12_password" > "$stage/p12-password.txt"
    chmod 600 "$stage/p12-password.txt"
    openssl base64 -A -in "$p12_file" > "$stage/p12-base64.txt"
    chmod 600 "$stage/p12-base64.txt"

    # 提交前校验 P12 可解析、私钥与证书匹配，确保不会写出损坏的身份文件。
    if ! ( export P12_PASSWORD="$p12_password"; \
        openssl pkcs12 -in "$p12_file" -passin env:P12_PASSWORD -noout >/dev/null 2>&1 ); then
        echo "generated PKCS#12 failed validation" >&2
        exit 1
    fi
    cert_pub="$stage/.cert.pub"
    key_pub="$stage/.key.pub"
    openssl x509 -in "$crt_file" -noout -pubkey > "$cert_pub"
    openssl pkey -in "$key_file" -pubout > "$key_pub"
    cmp -s "$cert_pub" "$key_pub" || {
        echo "generated private key does not match generated certificate" >&2
        exit 1
    }
    rm -f "$cert_pub" "$key_pub" "$config_file"
}

# 导出 macOS security import 可解析的 PKCS#12（PBE-SHA1-3DES + SHA-1 MAC），必要时兼容 OpenSSL legacy provider。
write_compatible_p12() {
    local stage="$1"
    local key_file="$2"
    local crt_file="$3"
    local p12_file="$4"
    local p12_password="$5"
    local error_log="$stage/.p12-export.err"

    if ( export P12_PASSWORD="$p12_password"; \
        openssl pkcs12 -export -name "$COMMON_NAME" -inkey "$key_file" -in "$crt_file" \
            -out "$p12_file" -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
            -passout env:P12_PASSWORD ) >/dev/null 2>"$error_log"; then
        rm -f "$error_log"
        return 0
    fi

    if openssl pkcs12 -help 2>&1 | grep -q -- '-legacy'; then
        if ( export P12_PASSWORD="$p12_password"; \
            openssl pkcs12 -export -legacy -name "$COMMON_NAME" -inkey "$key_file" -in "$crt_file" \
                -out "$p12_file" -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
                -passout env:P12_PASSWORD ) >/dev/null 2>"$error_log"; then
            rm -f "$error_log"
            return 0
        fi
    fi

    echo "failed to export macOS-compatible PKCS#12 using PBE-SHA1-3DES and SHA-1 MAC:" >&2
    cat "$error_log" >&2
    exit 1
}

# 在失败时回滚已替换文件并清理暂存目录，保证不会留下新旧混合的证书文件。
rollback_and_cleanup() {
    local status=$?
    local index name
    trap - EXIT
    if [[ "$FINISHED" -ne 1 ]]; then
        index=0
        while [[ "$index" -lt ${#COMMITTED[@]} ]]; do
            name="${COMMITTED[$index]}"
            rm -f "$OUT_DIR/$name" || true
            index=$((index + 1))
        done
        index=0
        while [[ "$index" -lt ${#BACKED_UP[@]} ]]; do
            name="${BACKED_UP[$index]}"
            if [[ -e "$BACKUP_DIR/$name" ]]; then
                rm -f "$OUT_DIR/$name" || true
                mv "$BACKUP_DIR/$name" "$OUT_DIR/$name" || true
            fi
            index=$((index + 1))
        done
    fi
    if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
        rm -rf "$STAGE_DIR" || true
    fi
    if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
        rm -rf "$BACKUP_DIR" || true
    fi
    exit "$status"
}

# 生成并校验全部新文件后，备份旧文件并逐项替换，任一步失败由 EXIT trap 回滚。
main() {
    local name existing_found
    local commit_index name_to_commit

    parse_args "$@"

    OUTPUT_FILES=(
        "nndesk-macos-signing.crt"
        "nndesk-macos-signing.p12"
        "p12-base64.txt"
        "p12-password.txt"
        "cert-info.txt"
        "nndesk-macos-signing.key"
    )
    BACKED_UP=()
    COMMITTED=()
    STAGE_DIR=""
    BACKUP_DIR=""
    FINISHED=0

    existing_found=0
    for name in "${OUTPUT_FILES[@]}"; do
        if [[ -e "$OUT_DIR/$name" ]]; then
            existing_found=1
            echo "existing certificate output detected: $OUT_DIR/$name" >&2
        fi
    done

    if [[ "$existing_found" -eq 1 && "$FORCE" -ne 1 ]]; then
        echo "Refusing to overwrite existing certificate files in '$OUT_DIR'. Use --force only after reading the warning below." >&2
        echo "WARNING: re-generating the certificate changes the leaf SHA-1 fingerprint and Designated Requirement; installed users may need to re-grant system permissions." >&2
        exit 1
    fi

    if [[ "$FORCE" -eq 1 ]]; then
        echo "WARNING: --force will generate a new certificate identity. Its leaf SHA-1 fingerprint and Designated Requirement will change, and existing users may need to re-grant macOS permissions." >&2
    fi

    umask 077
    mkdir -p "$OUT_DIR"
    chmod 700 "$OUT_DIR"
    OUT_DIR="$(cd "$OUT_DIR" && pwd)"

    STAGE_DIR="$(mktemp -d "$OUT_DIR/.nndesk-signing-stage.XXXXXX")"
    chmod 700 "$STAGE_DIR"
    trap rollback_and_cleanup EXIT

    generate_into_stage "$STAGE_DIR"

    for name in "${OUTPUT_FILES[@]}"; do
        if [[ ! -s "$STAGE_DIR/$name" ]]; then
            echo "generated output is missing or empty: $name" >&2
            exit 1
        fi
    done

    BACKUP_DIR="$(mktemp -d "$OUT_DIR/.nndesk-signing-backup.XXXXXX")"
    chmod 700 "$BACKUP_DIR"

    for name in "${OUTPUT_FILES[@]}"; do
        if [[ -e "$OUT_DIR/$name" ]]; then
            mv "$OUT_DIR/$name" "$BACKUP_DIR/$name"
            BACKED_UP+=("$name")
        fi
    done

    for name in "${OUTPUT_FILES[@]}"; do
        mv "$STAGE_DIR/$name" "$OUT_DIR/$name"
        COMMITTED+=("$name")
    done

    FINISHED=1

    echo "Certificate files generated in: $OUT_DIR"
    echo "  COMMON_NAME: $(sed -n 's/^COMMON_NAME=//p' "$OUT_DIR/cert-info.txt")"
    echo "  SHA1_FINGERPRINT: $(sed -n 's/^SHA1_FINGERPRINT=//p' "$OUT_DIR/cert-info.txt")"
    echo "  NOT_AFTER: $(sed -n 's/^NOT_AFTER=//p' "$OUT_DIR/cert-info.txt")"
    echo "Sensitive files (NEVER commit or share): nndesk-macos-signing.key, nndesk-macos-signing.p12, p12-password.txt, p12-base64.txt"
    echo "Back up the whole directory offline and configure the two GitHub Repository Secrets from p12-base64.txt and p12-password.txt."
}

main "$@"
