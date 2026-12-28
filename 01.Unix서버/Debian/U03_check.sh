#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-03
# @Category    : Unix Server
# @Platform    : Debian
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
    # pam_faillock.so 또는 faillock 설정 확인

    local is_secure=false
    local config_details=""

    # 1) /etc/pam.d/common-auth 또는 /etc/pam.d/system-auth 확인
    local pam_auth_files=(
        "/etc/pam.d/common-auth"
        "/etc/pam.d/common-account"
        "/etc/pam.d/system-auth"
        "/etc/pam.d/password-auth"
        "/etc/pam.d/login"
    )

    local -a unreadable=()
    local pam_content
    local matched_pam_file=""
    local pam_module_name=""
    local raw_pam_output=""
    local deny_val=""
    local newline=$'\n'

    for pam_file in "${pam_auth_files[@]}"; do
        if [[ ! -x /etc || ( ( -e /etc/pam.d || -L /etc/pam.d ) && ! -x /etc/pam.d ) ||
              ( -L "$pam_file" && ! -f "$pam_file" ) || ( -e "$pam_file" && ! -f "$pam_file" ) ]]; then
            unreadable+=("$pam_file")
            continue
        fi
        if [ -f "$pam_file" ]; then
            if ! pam_content=$(command_ran "cat -- $pam_file"; cat -- "$pam_file" 2>/dev/null); then
                unreadable+=("$pam_file")
                continue
            fi
            local auth_pattern='^[[:space:]]*-?auth[[:space:]]'
            local module_pattern='[[:space:]]([^[:space:]]*/)?pam_(faillock|tally2|tally)[.]so([[:space:]]|$)'
            raw_pam_output="$(sed 's/#.*//' <<< "$pam_content" |
                grep -E "$auth_pattern" | grep -E "$module_pattern" |
                grep -E 'pam_tally2?[.]so([[:space:]]|$)|pam_faillock[.]so[[:space:]].*[[:space:]]authfail([[:space:]]|$)|pam_faillock[.]so[[:space:]]+authfail([[:space:]]|$)' || true)"
            if [[ -n "$raw_pam_output" ]]; then
                matched_pam_file="$pam_file"

                # Determine which module
                if echo "$raw_pam_output" | grep -q "pam_faillock.so"; then
                    pam_module_name="pam_faillock.so"
                elif echo "$raw_pam_output" | grep -q "pam_tally2.so"; then
                    pam_module_name="pam_tally2.so"
                elif echo "$raw_pam_output" | grep -q "pam_tally.so"; then
                    pam_module_name="pam_tally.so"
                fi

                # Extract deny value
                deny_val=$(echo "$raw_pam_output" | grep -oE '(^|[[:space:]])deny=[0-9]+([[:space:]]|$)' | cut -d= -f2 | tr -d '[:space:]' | head -1 || echo "")

                if [ -n "$deny_val" ]; then
                    if [ "$deny_val" -ge 1 ] && [ "$deny_val" -le 10 ]; then
                        is_secure=true
                        config_details="${pam_module_name} deny=${deny_val}"
                    else
                        config_details="${pam_module_name} deny=${deny_val} (허용 범위 1~10회 이탈)"
                    fi
                else
                    config_details="${pam_module_name} deny 설정 없음"
                fi
                break
            fi
        fi
    done || true

    # 2) faillock.conf 확인 (Debian/Ubuntu)
    local conf_output=""
    if [[ "$pam_module_name" == pam_faillock.so && -z "$deny_val" ]] &&
       { [[ -d /etc/security && ! -x /etc/security ]] ||
         { [[ -L /etc/security/faillock.conf || -e /etc/security/faillock.conf ]] &&
           [[ ! -f /etc/security/faillock.conf || ! -r /etc/security/faillock.conf ]]; }; }; then
        unreadable+=("/etc/security/faillock.conf")
    elif [ "$pam_module_name" == "pam_faillock.so" ] && [ -f "/etc/security/faillock.conf" ]; then
        if [ -z "$deny_val" ]; then
            conf_output=$(command_ran "grep -E ^[[:space:]]*deny[[:space:]]*= /etc/security/faillock.conf"; grep -E "^[[:space:]]*deny[[:space:]]*=" /etc/security/faillock.conf 2>/dev/null) || {
                if (( $? > 1 )); then unreadable+=("/etc/security/faillock.conf"); fi
            }
            local conf_deny=$(echo "$conf_output" | sed 's/#.*//' | cut -d= -f2 | tr -d '[:space:]')
            if [[ "$conf_deny" =~ ^[0-9]+$ ]]; then
                if [ "$conf_deny" -ge 1 ] && [ "$conf_deny" -le 10 ]; then
                    is_secure=true
                    config_details="${config_details:-pam_faillock.so} (conf: deny=${conf_deny})"
                else
                    config_details="${config_details:-pam_faillock.so} (conf: deny=${conf_deny} 기준 초과)"
                fi
            fi
        fi
    fi

    # --- 명령어 실행 및 원본 출력 캡처 ---
    if [ -n "$matched_pam_file" ]; then
        command_result="[FILE: ${matched_pam_file}]${newline}${raw_pam_output}${newline}"
        command_executed="grep -E 'pam_faillock.so|pam_tally2.so' '${matched_pam_file}'"
    else
        local temp_output=""
        for pam_file in "${pam_auth_files[@]}"; do
            if [ -f "$pam_file" ]; then
                local grep_result=$(command_ran "grep -E pam_faillock.so|pam_tally2?.so $pam_file"; grep -E "pam_faillock.so|pam_tally2?.so" "$pam_file" 2>/dev/null || echo "")
                if [ -n "$grep_result" ]; then
                    temp_output="${temp_output}[${pam_file}]${newline}${grep_result}${newline}"
                fi
            fi
        done
        command_result="${temp_output:-[No pam_faillock.so or pam_tally2.so found in PAM configuration files]}${newline}"
        command_executed="grep -E 'pam_faillock.so|pam_tally2.so' /etc/pam.d/{common-auth,common-account,system-auth,password-auth,login}"
    fi

    if [ -n "$conf_output" ]; then
        command_result="${command_result}[FILE: /etc/security/faillock.conf]${newline}${conf_output}${newline}"
        command_executed="${command_executed}; grep -E '^deny' /etc/security/faillock.conf"
    fi

    # 최종 판정
    if (( ${#unreadable[@]} )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        command_result="설정 조회 불가: ${unreadable[*]}${newline}${raw_pam_output:-}"
        inspection_summary="계정 잠금 정책이 적용되는 PAM 설정 및 임계값 파일의 조회 권한을 확인하세요."
    elif [ "$is_secure" = true ] && [[ "$matched_pam_file" == */login && -f /etc/pam.d/common-auth ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="잠금 설정이 /etc/pam.d/login에만 있고 common-auth에는 없습니다. 다른 로그인 경로의 잠금 적용을 확인하세요."
    elif [ "$is_secure" = true ]; then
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
