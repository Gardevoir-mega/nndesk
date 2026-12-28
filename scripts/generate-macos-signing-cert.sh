#!/usr/bin/env bash
# @author kongweiguang
# 生成 macOS 长期固定代码签名自签证书（macOS / Linux / Windows Git Bash 均可用，仅依赖 OpenSSL）。
#
# 设计原因与约束：
# - ad-hoc 签名的 designated requirement 绑定单次构建 cdhash，升级后 macOS TCC 授权失效（issue #46）；
#   固定自签证书可把 DR 稳定在「bundle identifier + 证书叶子 SHA-1」，后续版本沿用既有系统权限授权；
# - 证书必须在所有构建间长期复用：重复运行只会生成新身份，一旦更换证书，用户仍需重新授权并重新分发安装包；
# - 输出的 P12 base64 与密码仅用于配置 GitHub Actions Secrets，严禁提交到仓库或打印到日志；
# - 默认写入 `./macos-signing/`（已被 .gitignore 忽略），拒绝覆盖已有证书，除非显式传 `--force`；
# - 全部产物先在隔离暂存目录生成，提交阶段带备份与失败回滚，绝不留下新旧混搭的证书与密码。

set -euo pipefail
umask 077

OUT_DIR="macos-signing"
COMMON_NAME="${MACOS_SIGNING_CERT_CN:-nnDesk Release Signing}"
DAYS="${MACOS_SIGNING_CERT_DAYS:-36500}"
FORCE=0

# 输出命令行参数帮助文本，供 --help 与非法参数报错路径复用。
usage() {
    cat <<'USAGE'
用法: scripts/generate-macos-signing-cert.sh [选项]

选项:
  --out-dir DIR   输出目录（默认 macos-signing，目录权限 700）
  --cn NAME       证书 Common Name（默认 "nnDesk Release Signing"，需与打包导入脚本一致）
  --days N        证书有效天数（默认 36500，约 100 年）
  --force         覆盖已有证书（会更换签名身份，导致旧版本 TCC 授权不再匹配）
  -h, --help      显示本帮助
USAGE
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --out-dir)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--out-dir requires a directory" >&2; exit 1; }
            OUT_DIR="$2"
            shift 2
            ;;
        --cn)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--cn requires a value" >&2; exit 1; }
            COMMON_NAME="$2"
            shift 2
            ;;
        --days)
            [[ $# -ge 2 && -n "$2" ]] || { echo "--days requires a number" >&2; exit 1; }
            DAYS="$2"
            shift 2
            ;;
        --force)
            FORCE=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
done

command -v openssl >/dev/null 2>&1 || {
    echo "openssl is required (Linux/macOS preinstalled; Windows install Git for Windows or OpenSSL)" >&2
    exit 1
}
[[ "$COMMON_NAME" =~ ^[A-Za-z0-9._\ ()-]+$ ]] || {
    echo "invalid --cn value; use letters, digits, spaces, '.', '_', '-', '(', ')' only" >&2
    exit 1
}
if [[ ! "$DAYS" =~ ^[0-9]+$ ]] || (( DAYS < 365 )); then
    echo "--days must be an integer >= 365" >&2
    exit 1
fi

OUTPUT_NAMES=(
    nndesk-macos-signing.key
    nndesk-macos-signing.crt
    nndesk-macos-signing.p12
    p12-base64.txt
    p12-password.txt
    cert-info.txt
)

# 覆盖前检查全部六个输出文件（含此前遗漏的 base64 与 cert-info），避免半覆盖或残留旧元数据。
if [[ "$FORCE" != "1" ]]; then
    for name in "${OUTPUT_NAMES[@]}"; do
        target="$OUT_DIR/$name"
        if [[ -e "$target" || -L "$target" ]]; then
            echo "refusing to overwrite existing signing identity in $OUT_DIR (pass --force only if rotating is intended)" >&2
            exit 1
        fi
    done
fi

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

STAGE_DIR="$(mktemp -d "$OUT_DIR/.staging.XXXXXX")"
chmod 700 "$STAGE_DIR"
BACKUP_DIR=""
BACKED_UP_NAMES=()
INSTALLED_NAMES=()
COMMIT_COMPLETE=0

# 回滚未完成的提交：仅删除本次已安装的新文件，再逐项还原备份，避免中途失败留下新旧混搭身份。
rollback_commit() {
    local i name target backup
    for ((i = 0; i < ${#INSTALLED_NAMES[@]}; i++)); do
        name="${INSTALLED_NAMES[$i]}"
        target="$OUT_DIR/$name"
        rm -f "$target" 2>/dev/null || true
    done
    if [[ -n "$BACKUP_DIR" && -d "$BACKUP_DIR" ]]; then
        for ((i = 0; i < ${#BACKED_UP_NAMES[@]}; i++)); do
            name="${BACKED_UP_NAMES[$i]}"
            backup="$BACKUP_DIR/$name"
            if [[ -e "$backup" || -L "$backup" ]]; then
                mv -f "$backup" "$OUT_DIR/$name" || true
            fi
        done
    fi
}

# 退出时保证清理暂存/备份目录；若提交未完成则先执行回滚，并保留原始退出码。
cleanup_on_exit() {
    local status=$?
    trap - EXIT
    if [[ "$COMMIT_COMPLETE" != "1" ]]; then
        rollback_commit
    fi
    rm -rf "$STAGE_DIR" 2>/dev/null || true
    if [[ -n "$BACKUP_DIR" ]]; then
        rm -rf "$BACKUP_DIR" 2>/dev/null || true
    fi
    exit "$status"
}
trap cleanup_on_exit EXIT

CONFIG_FILE="$STAGE_DIR/openssl.cnf"
cat > "$CONFIG_FILE" <<EOF
[req]
distinguished_name = dn
x509_extensions = v3_code_sign
prompt = no

[dn]
CN = $COMMON_NAME

[v3_code_sign]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = critical,codeSigning
subjectKeyIdentifier = hash
EOF

STAGE_KEY="$STAGE_DIR/nndesk-macos-signing.key"
STAGE_CRT="$STAGE_DIR/nndesk-macos-signing.crt"
STAGE_P12="$STAGE_DIR/nndesk-macos-signing.p12"
STAGE_BASE64="$STAGE_DIR/p12-base64.txt"
STAGE_PASSWORD="$STAGE_DIR/p12-password.txt"
STAGE_INFO="$STAGE_DIR/cert-info.txt"

# OpenSSL 与 LibreSSL 生成 RSA 密钥时都会向 stderr 打印 . / + / * 素数筛选进度字符（-quiet 在 LibreSSL 不支持），
# 成功路径把进度日志随暂存目录一并清理以保持输出干净；失败时原样回显 stderr，绝不吞真实报错。
if ! openssl req -x509 -newkey rsa:3072 -sha256 -days "$DAYS" -nodes \
    -config "$CONFIG_FILE" -extensions v3_code_sign \
    -keyout "$STAGE_KEY" -out "$STAGE_CRT" >/dev/null 2>"$STAGE_DIR/keygen.stderr"; then
    cat "$STAGE_DIR/keygen.stderr" >&2
    echo "failed to generate RSA code-signing key and certificate" >&2
    exit 1
fi
chmod 600 "$STAGE_KEY" "$STAGE_CRT"

P12_PASSWORD="$(openssl rand -hex 24)"
printf '%s' "$P12_PASSWORD" > "$STAGE_PASSWORD"
chmod 600 "$STAGE_PASSWORD"
export P12_PASSWORD
# macOS `security import` 不兼容 OpenSSL 3+ 默认的 PBES2/AES-256 + HMAC-SHA256 包，
# 必须使用 macOS Security 框架可解析的 PBE-SHA1-3DES + SHA-1 MAC 组合（与本地验证证书一致）。
openssl pkcs12 -export -inkey "$STAGE_KEY" -in "$STAGE_CRT" -name "$COMMON_NAME" \
    -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-3DES -macalg sha1 \
    -out "$STAGE_P12" -passout env:P12_PASSWORD >/dev/null
unset P12_PASSWORD
chmod 600 "$STAGE_P12"

# 单行 base64，供 GitHub Actions Secret MACOS_SIGNING_P12_BASE64 直接粘贴或经文件设置。
base64 < "$STAGE_P12" | tr -d '\r\n' > "$STAGE_BASE64"
chmod 600 "$STAGE_BASE64"

CERT_SHA1="$(openssl x509 -in "$STAGE_CRT" -noout -fingerprint -sha1 | sed 's/^.*=//' | tr -d ':' | tr '[:lower:]' '[:upper:]')"
[[ "$CERT_SHA1" =~ ^[0-9A-F]{40}$ ]] || {
    echo "failed to compute certificate SHA-1 fingerprint" >&2
    exit 1
}
NOT_AFTER="$(openssl x509 -in "$STAGE_CRT" -noout -enddate | sed 's/^notAfter=//')"
INFO_CONTENT="COMMON_NAME=$COMMON_NAME
CERT_SHA1=$CERT_SHA1
NOT_AFTER=$NOT_AFTER
"
if ! printf '%s' "$INFO_CONTENT" > "$STAGE_INFO"; then
    echo "failed to write certificate metadata file: $STAGE_INFO" >&2
    exit 1
fi
chmod 600 "$STAGE_INFO"

# 全部产物成功生成后，才在输出目录内建立备份并逐项替换；任意一步失败均由 trap 回滚。
BACKUP_DIR="$(mktemp -d "$OUT_DIR/.backup.XXXXXX")"
chmod 700 "$BACKUP_DIR"
for name in "${OUTPUT_NAMES[@]}"; do
    target="$OUT_DIR/$name"
    if [[ -e "$target" || -L "$target" ]]; then
        BACKED_UP_NAMES+=("$name")
        if ! mv "$target" "$BACKUP_DIR/$name"; then
            echo "failed to back up existing signing output: $target" >&2
            exit 1
        fi
    fi
done
for name in "${OUTPUT_NAMES[@]}"; do
    INSTALLED_NAMES+=("$name")
    if ! mv "$STAGE_DIR/$name" "$OUT_DIR/$name"; then
        echo "failed to install generated signing output: $OUT_DIR/$name" >&2
        exit 1
    fi
done
COMMIT_COMPLETE=1

echo "Generated macOS code-signing identity:"
echo "  CN:        $COMMON_NAME"
echo "  SHA-1:     $CERT_SHA1"
echo "  Not after: $NOT_AFTER"
echo "  Output:    $OUT_DIR"
echo
echo "Configure GitHub Actions repository secrets (never commit these files):"
echo "  gh secret set MACOS_SIGNING_P12_BASE64 < \"$OUT_DIR/p12-base64.txt\""
echo "  gh secret set MACOS_SIGNING_P12_PASSWORD < \"$OUT_DIR/p12-password.txt\""
echo "If --cn differs from the default, also set repository variable MACOS_SIGNING_CERT_CN to the same value."
