#!/usr/bin/env bash
# @author kongweiguang
# 挂载校验 macOS DMG 与自更新 .app.tar.gz 结构、签名及版本输出，不触碰 /Applications。

set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
    echo "Usage: $0 <installer.dmg> <updater.app.tar.gz> <expected-version> [expected-arch]" >&2
    exit 2
fi

DMG="$1"
ARCHIVE="$2"
EXPECTED="$3"
EXPECTED_ARCH="${4:-}"

if [[ -n "$EXPECTED_ARCH" ]]; then
    case "$EXPECTED_ARCH" in
        arm64|x86_64) ;;
        *)
            echo "invalid expected architecture: $EXPECTED_ARCH (expected arm64 or x86_64)" >&2
            exit 1
            ;;
    esac
else
    DMG_NAME="$(basename "$DMG")"
    case "$DMG_NAME" in
        *macos-aarch64*)
            EXPECTED_ARCH="arm64"
            ;;
        *macos-x86_64*)
            EXPECTED_ARCH="x86_64"
            ;;
        *)
            echo "warning: cannot infer expected arch from DMG filename '$DMG_NAME'; skipping arch check" >&2
            ;;
    esac
fi

[[ -f "$DMG" && -f "$ARCHIVE" ]] || {
    echo "macOS artifacts are missing: $DMG / $ARCHIVE" >&2
    exit 1
}
[[ "$(uname -s)" == "Darwin" ]] || {
    echo "macOS smoke must run on macOS" >&2
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
EXPECTED_BUNDLE_ID=""
if [[ -f "$PROJECT_ROOT/resources/macos/Info.plist" ]]; then
    EXPECTED_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$PROJECT_ROOT/resources/macos/Info.plist" 2>/dev/null || true)"
fi
if [[ -z "$EXPECTED_BUNDLE_ID" ]]; then
    EXPECTED_BUNDLE_ID="com.kongweiguang.nndesk"
fi

EXPECTED_CERT_SHA1="$(printf '%s' "${MACOS_SIGNING_CERT_SHA1:-}" | tr -d ': ' | tr '[:lower:]' '[:upper:]')"
if [[ ${#EXPECTED_CERT_SHA1} -ne 40 || "$EXPECTED_CERT_SHA1" == *[!0-9A-F]* ]]; then
    echo "MACOS_SIGNING_CERT_SHA1 must be set to the 40-hex SHA-1 fingerprint of the stable signing certificate" >&2
    exit 1
fi
EXPECTED_CERT_SHA1_LOWER="$(printf '%s' "$EXPECTED_CERT_SHA1" | tr '[:upper:]' '[:lower:]')"
EXPECTED_CERT_CN="${MACOS_SIGNING_CERT_CN:-nnDesk Release Signing}"

TEMP_ROOT="$(mktemp -d)"
MOUNT="$TEMP_ROOT/mount"
EXTRACT="$TEMP_ROOT/extract"

# 正常卸载仍被 helper 占用时强制卸载；退出清理允许挂载点尚未建立，避免覆盖原始失败原因。
cleanup() {
    hdiutil detach "$MOUNT" >/dev/null 2>&1 ||
        hdiutil detach "$MOUNT" -force >/dev/null 2>&1 || true
    rm -rf "$TEMP_ROOT"
}
trap cleanup EXIT

# attach 与 create 共享 runner 的瞬态占用风险；失败先清理半挂载，再以五次上限退避。
# 仅隐藏成功输出，逐次保留完整失败诊断与最终退出码，保持 macOS 自带 Bash 3.2 兼容。
attach_dmg() {
    local attempt output status=1
    for attempt in 1 2 3 4 5; do
        if output="$(hdiutil attach -nobrowse -readonly -mountpoint "$MOUNT" "$DMG" 2>&1)"; then
            return 0
        else
            status=$?
        fi
        printf 'hdiutil attach failed (%s/5, exit %s):\n%s\n' "$attempt" "$status" "$output" >&2
        hdiutil detach "$MOUNT" -force >/dev/null 2>&1 || true
        if [[ $attempt -lt 5 ]]; then
            sleep $((attempt * 2))
        fi
    done
    return "$status"
}

# 提取签名中叶子证书的 SHA-1 指纹（DER 字节摘要），用于确认实际签名身份与预期证书一致。
extract_leaf_sha1() {
    local target="$1"
    local label="$2"
    local cert_dir cert_file
    cert_dir="$(mktemp -d "$TEMP_ROOT/cert.XXXXXX")"
    cert_file="$cert_dir/leaf"
    if ! codesign -d --extract-certificates="$cert_file" "$target" >/dev/null 2>&1 || [[ ! -f "${cert_file}0" ]]; then
        echo "$label failed to extract signing certificate from $target" >&2
        return 1
    fi
    shasum -a 1 "${cert_file}0" | awk '{print toupper($1)}'
}

# 精确校验固定证书签名的身份、叶子指纹与 Designated Requirement，并拒绝 cdhash 退化。
verify_stable_identity() {
    local target="$1"
    local label="$2"
    local expected_identifier="$3"
    local details actual_sha1 actual_dr expected_dr

    details="$(codesign -dvvv "$target" 2>&1)" || {
        echo "$label failed to read code signature details for $target" >&2
        exit 1
    }
    if ! printf '%s\n' "$details" | grep -F "Authority=$EXPECTED_CERT_CN" >/dev/null; then
        echo "$label signing authority mismatch: expected '$EXPECTED_CERT_CN'" >&2
        exit 1
    fi

    actual_sha1="$(extract_leaf_sha1 "$target" "$label")" || exit 1
    [[ "$actual_sha1" == "$EXPECTED_CERT_SHA1" ]] || {
        echo "$label certificate fingerprint mismatch for $target: expected '$EXPECTED_CERT_SHA1', got '$actual_sha1'" >&2
        exit 1
    }

    actual_dr="$(codesign -d -r - "$target" 2>/dev/null | sed -n 's/^designated => //p')"
    if [[ "$actual_dr" == *cdhash* ]]; then
        echo "$label Designated Requirement degraded to cdhash for $target: '$actual_dr'" >&2
        exit 1
    fi
    expected_dr="identifier \"$expected_identifier\" and certificate leaf = H\"$EXPECTED_CERT_SHA1_LOWER\""
    [[ "$actual_dr" == "$expected_dr" ]] || {
        echo "$label Designated Requirement mismatch for $target: expected '$expected_dr', got '$actual_dr'" >&2
        exit 1
    }
}

# 统一校验 DMG 挂载包与自更新归档解压包的结构、Info.plist 关键字段、单架构切片、固定签名身份与版本输出。
verify_app_bundle() {
    local app="$1"
    local label="$2"
    local required bundle_id min_os bin_path bin_arch version

    for required in \
        "$app/Contents/Info.plist" \
        "$app/Contents/MacOS/nnDesk" \
        "$app/Contents/MacOS/nndesk-host" \
        "$app/Contents/Resources/nndesk.icns" \
        "$app/Contents/Resources/LICENSE" \
        "$app/Contents/Resources/README.md"; do
        [[ -f "$required" ]] || {
            echo "$label missing required file: $required" >&2
            exit 1
        }
    done
    [[ -x "$app/Contents/MacOS/nnDesk" && -x "$app/Contents/MacOS/nndesk-host" ]] || {
        echo "$label executables are not executable" >&2
        exit 1
    }

    bundle_id="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$app/Contents/Info.plist")"
    [[ "$bundle_id" == "$EXPECTED_BUNDLE_ID" ]] || {
        echo "$label CFBundleIdentifier mismatch: expected '$EXPECTED_BUNDLE_ID', got '$bundle_id'" >&2
        exit 1
    }
    min_os="$(/usr/libexec/PlistBuddy -c "Print :LSMinimumSystemVersion" "$app/Contents/Info.plist")"
    [[ "$min_os" == "13.0" ]] || {
        echo "$label LSMinimumSystemVersion mismatch: expected '13.0', got '$min_os'" >&2
        exit 1
    }

    if [[ -n "$EXPECTED_ARCH" ]]; then
        for bin_path in "$app/Contents/MacOS/nnDesk" "$app/Contents/MacOS/nndesk-host"; do
            bin_arch="$(lipo -archs "$bin_path" | xargs)"
            [[ "$bin_arch" == "$EXPECTED_ARCH" ]] || {
                echo "$label architecture mismatch for $bin_path: expected '$EXPECTED_ARCH', got '$bin_arch'" >&2
                exit 1
            }
        done
    fi

    codesign --verify --strict "$app/Contents/MacOS/nndesk-host"
    codesign --verify --deep --strict "$app"
    verify_stable_identity "$app/Contents/MacOS/nndesk-host" "$label (nndesk-host)" "nndesk-host"
    verify_stable_identity "$app" "$label" "$bundle_id"

    version="$("$app/Contents/MacOS/nnDesk" --version)"
    [[ "$version" == "nnDesk $EXPECTED" ]] || {
        echo "$label version mismatch: expected 'nnDesk $EXPECTED', got '$version'" >&2
        exit 1
    }
}

mkdir -p "$MOUNT" "$EXTRACT"
attach_dmg

verify_app_bundle "$MOUNT/nnDesk.app" "DMG bundle"

# 同时验证自更新归档顶层包含唯一 nnDesk.app 目录且内部零符号链接。
tar -xzf "$ARCHIVE" -C "$EXTRACT"
if find "$EXTRACT" -type l -print -quit | grep -q .; then
    echo "macOS updater archive contains forbidden symlink" >&2
    exit 1
fi
top_count="$(find "$EXTRACT" -mindepth 1 -maxdepth 1 | wc -l | tr -d ' ')"
if [[ "$top_count" -ne 1 || ! -d "$EXTRACT/nnDesk.app" || "$(basename "$(find "$EXTRACT" -mindepth 1 -maxdepth 1)")" != "nnDesk.app" ]]; then
    echo "macOS updater archive must contain exactly one top-level nnDesk.app directory (found $top_count)" >&2
    exit 1
fi
verify_app_bundle "$EXTRACT/nnDesk.app" "macOS updater archive"

echo "macOS DMG and updater archive smoke passed."
