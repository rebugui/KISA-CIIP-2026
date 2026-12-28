#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 중
# @Title       : 안전한 비밀번호 암호화 알고리즘 사용
# @Description : SHA512 또는更强 알고리즘 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-13"
ITEM_NAME="안전한 비밀번호 암호화 알고리즘 사용"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 비밀번호 암호화 알고리즘을 사용하여 사용자 계정 정보를 보호하기 위함"
GUIDELINE_THREAT="취약한 비밀번호 암호화 알고리즘을 사용할 경우, 노출된 계정에 대해 비인가자가 암호 복호화 공격을 통해 비밀번호를 획득할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="취약한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_REMEDIATION="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘 적용 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    # 진단 로직 구현
    # SHA512 또는更强 알고리즘 확인

    local is_secure=false
    local details=""
    local encrypt_method=""
    local pam_algorithm=""

    # 1) HP-UX: /etc/default/security 확인 (PASSWORD_* 파라미터)
    if [ -f /etc/default/security ]; then
        # HP-UX에서는 CRYPT_* 또는 PASSWORD_ALGORITHM 파라미터 확인
        encrypt_method=$(command_ran "awk /^(PASSWORD_ALGORITHM|CRYPT_ALGORITHM|CRYPT_ALGORITHMS_ALLOW)[[:space:]]*=/ { print; exit } /etc/default/security"; awk '/^(PASSWORD_ALGORITHM|CRYPT_ALGORITHM|CRYPT_ALGORITHMS_ALLOW)[[:space:]]*=/ { print; exit }' /etc/default/security 2>/dev/null || true)
        if [ -n "$encrypt_method" ]; then
            details="/etc/default/security: ${encrypt_method}"
        fi
    fi

    # 2) HP-UX PAM 설정 확인 (/etc/pam.d/passwd, /etc/pam.d/login, /etc/pam.d/su)
    local pam_files=(
        "/etc/pam.d/passwd"
        "/etc/pam.d/login"
        "/etc/pam.d/su"
    )

    for pam_file in "${pam_files[@]}"; do
        if [ -f "$pam_file" ]; then
            # HP-UX PAM에서 pam_unix.so 알고리즘 확인
            # SHA512 확인 (우선)
            command_ran "grep -q ^[^#]*pam_unix.so[^#]*sha512 $pam_file"
            if grep -q "^[^#]*pam_unix.so[^#]*sha512" "$pam_file" 2>/dev/null; then
                pam_algorithm="sha512"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            # SHA256 확인 (최소 허용)
            elif { command_ran "grep -q ^[^#]*pam_unix.so[^#]*sha256 $pam_file"; grep -q "^[^#]*pam_unix.so[^#]*sha256" "$pam_file" 2>/dev/null; }; then
                pam_algorithm="sha256"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            # yescrypt 확인 (더 강력함)
            elif { command_ran "grep -q ^[^#]*pam_unix.so[^#]*yescrypt $pam_file"; grep -q "^[^#]*pam_unix.so[^#]*yescrypt" "$pam_file" 2>/dev/null; }; then
                pam_algorithm="yescrypt"
                is_secure=true
                if [ -n "$details" ]; then
                    details="${details}, PAM (${pam_file}): ${pam_algorithm}"
                else
                    details="PAM (${pam_file}) pam_unix.so 알고리즘: ${pam_algorithm}"
                fi
                break
            fi
        fi
    done || true

    # 3) /etc/default/security의 알고리즘 확인
    if [ "$is_secure" = false ] && [ -n "$encrypt_method" ]; then
        # HP-UX에서 지원하는 안전한 알고리즘 확인
        if echo "$encrypt_method" | grep -qiE "=[[:space:]]*(sha512|sha256|yescrypt)([[:space:],]|$)"; then
            is_secure=true
        fi
    fi

    # 최종 판정
    # CRYPT_DEFAULT가 있으면 새 비밀번호에 쓰는 값이므로 우선한다.
    local crypt_default=""
    if [ -f /etc/default/security ]; then
        crypt_default=$(command_ran "awk -F= /^[[:space:]]*CRYPT_DEFAULT[[:space:]]*=/ { v=\$2; sub(/#.*/, \"\", v); gsub(/[[:space:]]/, \"\", v); last=v } END { print last } /etc/default/security"; awk -F= '/^[[:space:]]*CRYPT_DEFAULT[[:space:]]*=/ { v=$2; sub(/#.*/, "", v); gsub(/[[:space:]]/, "", v); last=v } END { print last }' /etc/default/security 2>/dev/null || true)
    fi
    if [ -n "$crypt_default" ]; then
        details="/etc/default/security: CRYPT_DEFAULT=${crypt_default}"
        case "$crypt_default" in
            5|6) is_secure=true ;;
            *) is_secure=false ;;
        esac
    fi

    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="안전한 비밀번호 암호화 알고리즘 사용됨 (${details})"
        command_result="${details}"
        command_executed="grep -E '^PASSWORD_ALGORITHM|^CRYPT_' /etc/default/security && grep 'pam_unix.so' /etc/pam.d/passwd /etc/pam.d/login"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        if [ -z "$details" ]; then
            inspection_summary="비밀번호 암호화 알고리즘 미설정 또는 약한 알고리즘 사용 (MD5, DES 등)"
            local encrypt_check=$(command_ran "grep -E ^PASSWORD_ALGORITHM|^CRYPT_ /etc/default/security"; grep -E '^PASSWORD_ALGORITHM|^CRYPT_' /etc/default/security 2>/dev/null || echo "No encryption algorithm configured")
            command_result="${encrypt_check}"
        else
            inspection_summary="비밀번호 암호화 알고리즘 부적절 (${details})"
            command_result="${details}"
        fi
        command_executed="grep -E '^PASSWORD_ALGORITHM|^CRYPT_' /etc/default/security && grep 'pam_unix.so' /etc/pam.d/passwd /etc/pam.d/login"
    fi

    # echo ""
    # echo "진단 결과: ${status}"
    # echo "판정: ${diagnosis_result}"
    # echo "설명: ${inspection_summary}"
    # echo ""

    if [ "$is_secure" != true ] && [ -z "${crypt_default:-}" ] && [ -e /etc/default/security ] && [ ! -r /etc/default/security ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/default/security를 읽을 수 없어 비밀번호 암호화 설정을 확인하지 못함"
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    # 정책을 바꿔도 재설정하지 않은 계정의 해시는 남으므로 저장 값을 확인한다.
    if [[ "$diagnosis_result" == GOOD ]]; then
        local hash_file hash_result="" weak_names="" hash_unknown=""
        for hash_file in /etc/shadow /etc/passwd; do
            if [[ ! -e "$hash_file" ]]; then
                [[ "$hash_file" == /etc/passwd ]] && hash_unknown="$hash_file"
                continue
            fi
            if [[ ! -r "$hash_file" ]] || ! hash_result=$(command_ran "awk $hash_file"; awk -F: '
                /^[#+-]/ { next }
                $2 ~ /^[$](1|md5|2[aby]?)[$,]/ || (length($2) == 13 && $2 ~ /^[.\/0-9A-Za-z]+$/) { printf "%s ", $1 }
            ' "$hash_file" 2>/dev/null); then
                hash_unknown="$hash_file"
                continue
            fi
            weak_names+="$hash_result"
        done
        if [[ -n "$weak_names" ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="취약한 알고리즘(MD5·crypt 등)으로 저장된 계정: ${weak_names% }"
            command_result="${command_result} / ${inspection_summary}"
        elif [[ -n "$hash_unknown" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="${hash_unknown}의 저장 해시를 확인하지 못함"
        fi
    fi

    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "${command_executed}" \
        "${GUIDELINE_PURPOSE}" \
        "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" \
        "${GUIDELINE_CRITERIA_BAD}" \
        "${GUIDELINE_REMEDIATION}"

    # 결과 저장 확인
    verify_result_saved "${ITEM_ID}"

    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
