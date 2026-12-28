#!/usr/bin/env bash
# @author kongweiguang
# 独立校验 macOS nnDesk.app 签名：Bundle Identifier、签名身份、证书指纹、Designated Requirement、
# Entitlements、签名完整性，并支持对比两个版本的签名结果。

set -euo pipefail

TEMP_DIR=""
OVERALL_FAILED=0

# 输出独立应用签名校验脚本的用法。
usage() {
    cat <<'EOF'
Usage: bash scripts/verify-macos-app-signing.sh <nnDesk.app> [--compare <other-nnDesk.app>]

Uses codesign, security and spctl (when available) to report bundle identifier,
signing authority, leaf certificate SHA-1, designated requirement, entitlements,
signature integrity, trust assessment and Gatekeeper assessment.
Exits non-zero when signature integrity fails or the designated requirement
degrades to cdhash.
EOF
}

# 清理校验过程创建的临时证书目录。
cleanup_temp() {
    if [[ -n "$TEMP_DIR" && -d "$TEMP_DIR" ]]; then
        rm -rf "$TEMP_DIR"
    fi
}

# 从已提取的 DER 证书计算冒号分隔的大写 SHA-1 指纹。
format_der_sha1() {
    local der_file="$1"
    local raw
    raw="$(shasum -a 1 "$der_file" | awk '{print toupper($1)}')"
    printf '%s' "$raw" | sed 's/../&:/g; s/:$//'
}

# 校验单个应用并输出结构化签名信息；返回非零表示签名完整性或指定要求不满足稳定签名要求。
inspect_app() {
    local app="$1"
    local failed=0
    local plist details signing_identity cert_identifier bundle_id
    local cert_dir cert_prefix cert_fingerprint
    local designated_requirement dr_status
    local entitlements entitlements_hash
    local verify_output verify_status
    local trust_output trust_status
    local spctl_output spctl_status
    local host_bin host_verify_status

    if [[ ! -d "$app" ]]; then
        echo "APP_PATH_IS_DIRECTORY=no"
        echo "APP_PATH=$app"
        return 1
    fi

    plist="$app/Contents/Info.plist"
    bundle_id=""
    if [[ -f "$plist" ]]; then
        bundle_id="$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$plist" 2>/dev/null || true)"
    fi
    if [[ -z "$bundle_id" ]]; then
        failed=1
    fi

    details="$(codesign -dvvv "$app" 2>&1 || true)"
    signing_identity="$(printf '%s\n' "$details" | sed -n 's/^Authority=//p' | head -n 1)"
    cert_identifier="$(printf '%s\n' "$details" | sed -n 's/^Identifier=//p' | head -n 1)"

    cert_dir="$(mktemp -d "$TEMP_DIR/cert.XXXXXX")"
    cert_prefix="$cert_dir/leaf"
    cert_fingerprint="<unavailable>"
    if codesign -d --extract-certificates="$cert_prefix" "$app" >/dev/null 2>&1 && [[ -f "${cert_prefix}0" ]]; then
        cert_fingerprint="$(format_der_sha1 "${cert_prefix}0")"
    else
        failed=1
    fi

    designated_requirement="$(codesign -d -r - "$app" 2>/dev/null | sed -n 's/^designated => //p' || true)"
    if [[ -z "$designated_requirement" ]]; then
        designated_requirement="<missing>"
        dr_status="missing"
        failed=1
    elif [[ "$designated_requirement" == *cdhash* ]]; then
        dr_status="degraded-to-cdhash"
        failed=1
    elif [[ "$designated_requirement" == *'certificate leaf = H"'* ]]; then
        dr_status="stable-certificate-leaf"
    else
        dr_status="unexpected"
        failed=1
    fi

    entitlements="$(codesign -d --entitlements :- "$app" 2>/dev/null || true)"
    if [[ -z "${entitlements//[[:space:]]/}" ]]; then
        entitlements="<none>"
        entitlements_hash="none"
    else
        entitlements_hash="$(printf '%s' "$entitlements" | shasum -a 256 | awk '{print $1}')"
    fi

    verify_status=0
    verify_output="$(codesign --verify --deep --strict --verbose=2 "$app" 2>&1)" || verify_status=$?
    if [[ "$verify_status" -eq 0 ]]; then
        signature_integrity="valid"
    else
        signature_integrity="invalid"
        failed=1
    fi

    host_bin="$app/Contents/MacOS/nndesk-host"
    host_verify_status="absent"
    if [[ -f "$host_bin" ]]; then
        if codesign --verify --strict "$host_bin" >/dev/null 2>&1; then
            host_verify_status="valid"
        else
            host_verify_status="invalid"
            failed=1
        fi
    fi

    trust_output="$(security verify-cert -c "${cert_prefix}0" -p codeSign -L 2>&1 || true)"
    trust_status="$(printf '%s\n' "$trust_output" | sed -n '1p')"
    if [[ -z "$trust_status" ]]; then
        trust_status="<no output>"
    fi

    if command -v spctl >/dev/null 2>&1; then
        spctl_output="$(spctl --assess --type execute --verbose=4 "$app" 2>&1 || true)"
        if printf '%s\n' "$spctl_output" | grep -q "accepted"; then
            spctl_status="accepted"
        else
            spctl_status="rejected"
        fi
    else
        spctl_status="unavailable"
    fi

    echo "BUNDLE_IDENTIFIER=${bundle_id:-<missing>}"
    echo "CODE_SIGNATURE_IDENTIFIER=${cert_identifier:-<missing>}"
    echo "SIGNING_IDENTITY=${signing_identity:-<missing>}"
    echo "CERT_SHA1=$cert_fingerprint"
    echo "DESIGNATED_REQUIREMENT=$designated_requirement"
    echo "DESIGNATED_REQUIREMENT_STATUS=$dr_status"
    echo "ENTITLEMENTS_SHA256=$entitlements_hash"
    echo "ENTITLEMENTS:"
    printf '%s\n' "$entitlements"
    echo "SIGNATURE_INTEGRITY=$signature_integrity"
    if [[ "$signature_integrity" != "valid" && -n "$verify_output" ]]; then
        echo "SIGNATURE_VERIFY_DETAILS=$verify_output"
    fi
    echo "HOST_SIGNATURE_INTEGRITY=$host_verify_status"
    echo "CERT_TRUST_ASSESSMENT=$trust_status"
    echo "SPCTL_ASSESSMENT=$spctl_status"
    if [[ -n "$spctl_output" && "$spctl_status" == "rejected" ]]; then
        echo "SPCTL_DETAILS=$spctl_output"
    fi
    return "$failed"
}

# 从 inspect_app 输出文件读取指定字段的首行值。
read_field() {
    local file="$1"
    local key="$2"
    sed -n "s/^${key}=//p" "$file" | head -n 1
}

# 对比两个版本的结构化签名字段，任一项不一致即判定失败。
compare_apps() {
    local primary_file="$1"
    local secondary_file="$2"
    local key primary_value secondary_value

    for key in BUNDLE_IDENTIFIER CODE_SIGNATURE_IDENTIFIER SIGNING_IDENTITY CERT_SHA1 DESIGNATED_REQUIREMENT ENTITLEMENTS_SHA256; do
        primary_value="$(read_field "$primary_file" "$key")"
        secondary_value="$(read_field "$secondary_file" "$key")"
        if [[ "$primary_value" == "$secondary_value" ]]; then
            echo "COMPARE_${key}=SAME"
        else
            echo "COMPARE_${key}=DIFFERENT"
            echo "  primary_${key}=$primary_value"
            echo "  secondary_${key}=$secondary_value"
            OVERALL_FAILED=1
        fi
    done
}

# 主入口：解析应用路径与可选对比路径，输出并校验签名信息。
main() {
    local app=""
    local compare_app=""
    local primary_file secondary_file

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --compare)
                [[ $# -ge 2 ]] || { echo "--compare requires an app path" >&2; exit 2; }
                compare_app="$2"
                shift 2
                ;;
            --help|-h)
                usage
                exit 0
                ;;
            -*)
                echo "unknown option: $1" >&2
                usage >&2
                exit 2
                ;;
            *)
                if [[ -z "$app" ]]; then
                    app="$1"
                else
                    echo "unexpected argument: $1" >&2
                    exit 2
                fi
                shift
                ;;
        esac
    done

    [[ -n "$app" ]] || {
        usage >&2
        exit 2
    }
    [[ "$(uname -s)" == "Darwin" ]] || {
        echo "verify-macos-app-signing.sh must run on macOS" >&2
        exit 1
    }
    for tool in codesign security shasum; do
        command -v "$tool" >/dev/null 2>&1 || {
            echo "required macOS tool is missing: $tool" >&2
            exit 1
        }
    done

    TEMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nndesk-verify-app.XXXXXX")"
    trap cleanup_temp EXIT
    chmod 700 "$TEMP_DIR"
    primary_file="$TEMP_DIR/primary.txt"
    secondary_file="$TEMP_DIR/secondary.txt"

    echo "=== Signing inspection: $app ==="
    if ! inspect_app "$app" > "$primary_file"; then
        OVERALL_FAILED=1
    fi
    cat "$primary_file"

    if [[ -n "$compare_app" ]]; then
        echo "=== Signing inspection: $compare_app ==="
        if ! inspect_app "$compare_app" > "$secondary_file"; then
            OVERALL_FAILED=1
        fi
        cat "$secondary_file"
        echo "=== Version signing comparison ==="
        compare_apps "$primary_file" "$secondary_file"
    fi

    if [[ "$OVERALL_FAILED" -ne 0 ]]; then
        echo "APP_SIGNING_VERIFICATION=FAIL" >&2
        exit 1
    fi
    echo "APP_SIGNING_VERIFICATION=PASS"
}

main "$@"
