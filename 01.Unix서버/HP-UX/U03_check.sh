#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 계정 잠금 임계값 설정
# @Description : pam_faillock.so 또는 faillock 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-03"
ITEM_NAME="계정 잠금 임계값 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="계정 탈취 목적의 무차별 대입 공격 시 해당 계정을 잠금으로써 인증 요청에 응답하는 리소스 낭비를 차단하고 대입 공격으로 인한 비밀번호 노출 공격을 무력화하기 위함"
GUIDELINE_THREAT="계정 잠금 임계값이 설정되어 있지 않을 경우, 비밀번호 탈취 공격(무차별 대입 공격, 사전 대입 공격, 추측 공격 등)의 인증 요청에 대해 설정된 비밀번호가 일치할 때까지 지속적으로 응답하여 해당 계정의 비밀번호가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 잠금 임계값이 10회 이하의 값으로 설정된 경우"
GUIDELINE_CRITERIA_BAD="계정 잠금 임계값이 설정되어 있지 않거나, 10회 이하의 값으로 설정되지 않은 경우"
GUIDELINE_REMEDIATION="계정 잠금 임계값을 10회 이하로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {
    echo "===================================================================" >&2
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}" >&2
    echo "심각도: ${SEVERITY}" >&2
    echo "===================================================================" >&2
    echo "" >&2

    diagnosis_result="unknown"
    status="미진단"
    inspection_summary=""
    command_result=""
    command_executed=""

    # 진단 로직 구현
    # HP-UX: /etc/pam.d/passwd에서 계정 잠금 설정 확인

    local is_secure=false
    local config_details=""
    local newline=$'\n'
    local matched_pam_file=""
    local lock_disabled=false
    local raw_pam_output=""
    local raw_security_output=""

    # HP-UX PAM 설정 확인
    local pam_auth_files=(
        "/etc/pam.d/passwd"
        "/etc/pam.d/system-auth"
        "/etc/pam.d/login"
    )

    for pam_file in "${pam_auth_files[@]}"; do
        if [ -f "$pam_file" ]; then
            # HP-UX: pam_tally.so 또는 pam_unix.so with max_retries 확인
            command_ran "grep -E pam_tally.so|max_retries $pam_file"
            if grep -E "pam_tally.so|max_retries" "$pam_file" 2>/dev/null | grep -v "^#" > /dev/null; then
                matched_pam_file="$pam_file"
                raw_pam_output=$(command_ran "grep -E pam_tally.so|max_retries $pam_file"; grep -E "pam_tally.so|max_retries" "$pam_file" 2>/dev/null | grep -v "^#" || echo "")

                if echo "$raw_pam_output" | grep -q "pam_tally.so"; then
                    local deny=$(echo "$raw_pam_output" | grep "pam_tally.so" | grep -oE 'deny=[0-9]+' | cut -d= -f2 | head -1)
                    local unlock_time=$(echo "$raw_pam_output" | grep "pam_tally.so" | grep -oE 'unlock_time=[0-9]+' | cut -d= -f2 | head -1)

                    [[ ! "$deny" =~ ^0+$ ]] || lock_disabled=true
                    if [ -n "$deny" ] && [ "$deny" -ge 1 ] && [ "$deny" -le 10 ]; then
                        is_secure=true
                        config_details="pam_tally.so deny=${deny}"
                    else
                        config_details="pam_tally.so deny=${deny:-N/A}"
                    fi
                elif echo "$raw_pam_output" | grep -q "max_retries"; then
                    local max_retries=$(echo "$raw_pam_output" | grep "max_retries" | grep -oE 'max_retries=[0-9]+' | cut -d= -f2 | head -1)

                    [[ ! "$max_retries" =~ ^0+$ ]] || lock_disabled=true
                    if [ -n "$max_retries" ] && [ "$max_retries" -ge 1 ] && [ "$max_retries" -le 10 ]; then
                        is_secure=true
                        config_details="max_retries=${max_retries}"
                    else
                        config_details="max_retries=${max_retries:-N/A}"
                    fi
                fi
                break
            fi
        fi
    done || true

    # HP-UX: /etc/default/security에서 PASSWORD_RETRIES 확인
    if [ -f "/etc/default/security" ]; then
        raw_security_output=$(command_ran "grep ^PASSWORD_RETRIES /etc/default/security"; grep "^PASSWORD_RETRIES" /etc/default/security 2>/dev/null || echo "")
        local password_retries=$(echo "$raw_security_output" | grep -oE '[0-9]+' | head -1)

        if [ -n "$password_retries" ]; then
            [[ ! "$password_retries" =~ ^0+$ ]] || lock_disabled=true
            if [ "$password_retries" -ge 1 ] && [ "$password_retries" -le 10 ]; then
                is_secure=true
                config_details="${config_details:+${config_details}, }PASSWORD_RETRIES=${password_retries}"
            else
                config_details="${config_details:+${config_details}, }PASSWORD_RETRIES=${password_retries} (기준 밖)"
            fi
        fi
    fi

    # --- 명령어 실행 및 원본 출력 캡처 ---
    if [ -n "$matched_pam_file" ]; then
        command_result="[FILE: ${matched_pam_file}]${newline}${raw_pam_output}${newline}"
        command_executed="grep -E 'pam_tally.so|max_retries' '${matched_pam_file}'"
    else
        local temp_output=""
        for pam_file in "${pam_auth_files[@]}"; do
            if [ -f "$pam_file" ]; then
                local grep_result=$(command_ran "grep -E pam_tally.so|max_retries $pam_file"; grep -E "pam_tally.so|max_retries" "$pam_file" 2>/dev/null || echo "")
                if [ -n "$grep_result" ]; then
                    temp_output="${temp_output}[${pam_file}]${newline}${grep_result}${newline}"
                fi
            fi
        done
        command_result="${temp_output:-[No pam_tally.so or max_retries found in PAM configuration files]}${newline}"
        command_executed="grep -E 'pam_tally.so|max_retries' /etc/pam.d/{passwd,system-auth,login}"
    fi

    if [ -n "$raw_security_output" ]; then
        command_result="${command_result}[FILE: /etc/default/security]${newline}${raw_security_output}${newline}"
        command_executed="${command_executed}; grep '^PASSWORD_RETRIES' /etc/default/security"
    fi

    # 최종 판정
    # 11.v3의 AUTH_MAXTRIES가 기준 밖이면 다른 값으로 양호를 내지 않는다.
    local auth_maxtries=""
    if [ -f /etc/default/security ]; then
        auth_maxtries=$(command_ran "awk -F= /^[[:space:]]*AUTH_MAXTRIES[[:space:]]*=/ { v=\$2; sub(/#.*/, \"\", v); gsub(/[[:space:]]/, \"\", v); last=v } END { print last } /etc/default/security"; awk -F= '/^[[:space:]]*AUTH_MAXTRIES[[:space:]]*=/ { v=$2; sub(/#.*/, "", v); gsub(/[[:space:]]/, "", v); last=v } END { print last }' /etc/default/security 2>/dev/null || true)
    fi
    if [[ "$auth_maxtries" =~ ^[0-9]+$ ]] && { [ "$auth_maxtries" -lt 1 ] || [ "$auth_maxtries" -gt 10 ]; }; then
        is_secure=false
        config_details="${config_details:+${config_details}, }AUTH_MAXTRIES=${auth_maxtries} (기준 밖)"
    elif [[ "$auth_maxtries" =~ ^[0-9]+$ ]] && [ -z "${config_details:-}" ]; then
        # 다른 잠금 설정이 없으면 11.v3의 AUTH_MAXTRIES 값으로 판정한다.
        is_secure=true
        config_details="AUTH_MAXTRIES=${auth_maxtries}"
    fi

    if [ "$lock_disabled" = true ]; then
        is_secure=false
        config_details="${config_details:+${config_details}, }잠금 값 0(비활성)"
    fi

    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="계정 잠금 임계값 적절히 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="계정 잠금 임계값 미설치 또는 부적절 (${config_details:-모듈 설정 없음})"
    fi

    echo "" >&2
  #  echo "진단 결과: ${status}" >&2
  # echo "판정: ${diagnosis_result}" >&2
  # echo "설명: ${inspection_summary}" >&2
    echo "" >&2

    if [ -e /etc/default/security ] && [ ! -r /etc/default/security ] && [ "$is_secure" != true ] && [ -z "${config_details:-}" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/default/security를 읽을 수 없어 계정 잠금 임계값을 확인하지 못함"
    fi

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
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

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
