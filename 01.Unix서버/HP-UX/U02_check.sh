#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-02
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 복잡성 설정 및 최소/최대 사용 기간 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-02"
ITEM_NAME="비밀번호 관리 정책 설정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="사용자의 비밀번호 복잡성과 주기적 변경을 통해 시스템 보안을 강화하기 위함"
GUIDELINE_THREAT="비밀번호 관련 정책이 설정되지 않을 경우, 비인가자의 각종 공격(무차별 대입 공격, 사전 대입 공격 등)에 의해 비밀번호가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 관리 정책이 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 관리 정책이 설정되지 않은 경우"
GUIDELINE_REMEDIATION="root 계정을 포함한 사용자 계정의 비밀번호를 영문, 숫자, 특수 문자를 포함하여 최소 8 자리 이상 및 최소 사용 기간 1일, 최대 사용 기간 90일, 최근 비밀번호 기억 4회 이상으로 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {

    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""

    # 진단 로직 구현
    # 1) HP-UX PAM 설정 확인 (/etc/pam.d/passwd)
    # 2) /etc/default/security의 비밀번호 복잡성 설정 확인

    local is_secure=false
    local found_pam_module=false
    local complexity_ok=false
    local age_ok=false

    # Raw command outputs
    local pam_output=""
    local security_output=""
    local newline=$'\n'

    # ============================================================================
    # 1) HP-UX PAM 설정 확인
    # ============================================================================
    local pam_file="/etc/pam.d/passwd"
    local active_pam_file=""
    local pam_module="" config_details=""

    if [ -f "$pam_file" ]; then
        # HP-UX는 pam_unix.so 또는 pam_hpsec.so 확인
        if command_exec grep -q "pam_unix.so" "$pam_file" 2>/dev/null; then
            pam_module="pam_unix.so"
            found_pam_module=true
            active_pam_file="$pam_file"
        elif command_exec grep -q "pam_hpsec.so" "$pam_file" 2>/dev/null; then
            pam_module="pam_hpsec.so"
            found_pam_module=true
            active_pam_file="$pam_file"
        fi

        if [ "$found_pam_module" = true ]; then
            config_details="[PAM 모듈] ${pam_module} 확인됨"
            pam_output=$(command_exec grep -E "^[\s]*password.*${pam_module}" "$active_pam_file" 2>/dev/null || echo "password 설정 줄 확인 불가")
        else
            pam_output=$(command_exec grep -E "pam_unix.so|pam_hpsec.so" "$pam_file" 2>/dev/null || {
                if [[ $? == 1 ]]; then echo "해당 모듈 없음"; else echo "확인 불가 (조회 실패)"; fi
            })
        fi
    else
        config_details="[PAM 모듈] /etc/pam.d/passwd 파일 없음"
        # 원본 ls -l 출력 저장 (파일 존재 여부 확인)
        pam_output=$(command_exec ls -l "$pam_file" 2>/dev/null || echo "파일 없음")
    fi

    # ============================================================================
    # 2) HP-UX 비밀번호 정책 확인 (/etc/default/security)
    # ============================================================================
    local security_file="/etc/default/security"

    if [ -f "$security_file" ]; then
        local grep_rc=0
        security_output=$(command_exec grep -E '^[[:space:]]*(MIN_PASSWORD_LENGTH|PASSWORD_HISTORY_DEPTH|HISTORY|PASSWORD_M(IN|AX)(_WEEKS|DAYS)|PASSWORD_MIN_(DIGIT|SPECIAL|UPPER_CASE|LOWER_CASE)_CHARS)[[:space:]]*=' "$security_file" 2>/dev/null) || grep_rc=$?
        if (( grep_rc == 1 )); then
            security_output="관련 설정 없음"
        elif (( grep_rc > 1 )); then
            security_output="확인 불가 (설정 조회 실패)"
        fi
        # 요약은 기존 네 항목만 사용하고 현황에는 전체 정책 조회 결과를 남긴다.
        local min_password_length password_history_depth password_max_weeks password_min_weeks summary_settings
        summary_settings=$(grep -E "^[\s]*(MIN_PASSWORD_LENGTH|PASSWORD_HISTORY_DEPTH|PASSWORD_MAX_WEEKS|PASSWORD_MIN_WEEKS)" <<< "$security_output" || true)
        min_password_length=$(echo "$summary_settings" | grep "MIN_PASSWORD_LENGTH" | awk -F= '{print $2}' | tr -d ' ' || true)
        password_history_depth=$(echo "$summary_settings" | grep "PASSWORD_HISTORY_DEPTH" | awk -F= '{print $2}' | tr -d ' ' || true)
        password_max_weeks=$(echo "$summary_settings" | grep "PASSWORD_MAX_WEEKS" | awk -F= '{print $2}' | tr -d ' ' || true)
        password_min_weeks=$(echo "$summary_settings" | grep "PASSWORD_MIN_WEEKS" | awk -F= '{print $2}' | tr -d ' ' || true)

        config_details="${config_details} | [복잡성] MIN_PASSWORD_LENGTH=${min_password_length:-미설정}, "
        config_details="${config_details}PASSWORD_HISTORY_DEPTH=${password_history_depth:-미설정}"
        config_details="${config_details} | [사용 기간] PASSWORD_MAX_WEEKS=${password_max_weeks:-미설정}, "
        config_details="${config_details}PASSWORD_MIN_WEEKS=${password_min_weeks:-미설정}"

        # 판정: MIN_PASSWORD_LENGTH >= 8
        # 주: HP-UX는 주(week) 단위로 사용 기간을 관리
        local policy=""
        if ! policy=$(command_exec LC_ALL=C awk '
                /^[[:space:]]*#/ { next }
                index($0, "=") {
                    key=substr($0, 1, index($0, "=") - 1); value=substr($0, index($0, "=") + 1)
                    sub(/#.*/, "", value); gsub(/[[:space:]]/, "", key); gsub(/[[:space:]]/, "", value); v[key]=value
                }
                function check(key, low, high, required) {
                    if (!(key in v)) { if (required) bad=1; return }
                    if (v[key] !~ /^-?[0-9]+$/) unknown=1
                    else if (v[key]+0 < low || v[key]+0 > high) bad=1
                }
                END {
                    check("MIN_PASSWORD_LENGTH", 8, 99999, 1)
                    check("PASSWORD_MIN_DIGIT_CHARS", 1, 99999, 1)
                    check("PASSWORD_MIN_SPECIAL_CHARS", 1, 99999, 1)
                    upper="PASSWORD_MIN_UPPER_CASE_CHARS"; lower="PASSWORD_MIN_LOWER_CASE_CHARS"
                    if ((upper in v && v[upper] !~ /^[0-9]+$/) || (lower in v && v[lower] !~ /^[0-9]+$/)) unknown=1
                    else if (v[upper] + v[lower] < 1) bad=1
                    check("PASSWORD_HISTORY_DEPTH", 4, 99999, 0)
                    check("HISTORY", 4, 99999, 0)
                    check("PASSWORD_MAXDAYS", 1, 90, !("PASSWORD_MAX_WEEKS" in v))
                    check("PASSWORD_MAX_WEEKS", 1, 13, 0)
                    check("PASSWORD_MINDAYS", 1, 99999, !("PASSWORD_MIN_WEEKS" in v))
                    check("PASSWORD_MIN_WEEKS", 1, 99999, 0)
                    history_set = ("PASSWORD_HISTORY_DEPTH" in v) || ("HISTORY" in v)
                    print (bad ? "bad" : (unknown ? "unknown" : (history_set ? "ok" : "nohistory")))
                }
            ' "$security_file" 2>/dev/null); then
            policy=unknown
        fi
        if [ "$policy" = ok ]; then
            complexity_ok=true
            age_ok=true
        fi
    else
        config_details+=" | [보안 정책] /etc/default/security 파일 없음"
        security_output=$(command_exec ls -l "$security_file" 2>/dev/null || echo "파일 없음")
    fi

    # ============================================================================
    # 최종 판정
    # ============================================================================
    # 복잡성 설정과 사용 기간 설정 모두 확인되어야 양호
    if [ "$complexity_ok" = true ] && [ "$age_ok" = true ]; then
        is_secure=true
    fi

    # PAM 설정 파일이 없으면 /etc/default/security 값으로 판정한다.
    if [ "$found_pam_module" = false ] && { [ -e "$pam_file" ] || [ ! -f "$security_file" ]; }; then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 복잡성 정책 미설정 (PAM 모듈 없음)"
    elif [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="비밀번호 관리 정책 적절하게 설정됨 (${config_details})"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="비밀번호 관리 정책 부적절하게 설정됨 (${config_details})"
    fi

    if [ "${policy:-}" = unknown ] && [ "$diagnosis_result" = "VULNERABLE" ] && { [ "$found_pam_module" = true ] || [ ! -e "$pam_file" ]; }; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/default/security를 읽지 못했거나 값을 정수로 해석할 수 없습니다. 설정을 직접 확인하세요."
    fi

    if [ "${policy:-}" = nohistory ] && { [ "$found_pam_module" = true ] || [ ! -e "$pam_file" ]; }; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="비밀번호 기억 횟수(PASSWORD_HISTORY_DEPTH 또는 HISTORY 4 이상) 설정을 확인할 수 없습니다."
    fi

    command_result="- ${pam_file}: ${pam_output//$'\n'/$'\n'- PAM: }"
    command_result+="${newline}- ${security_file}: ${security_output//$'\n'/$'\n'- 설정: }"

    # 결과 생성 (PC 패턴: 스크립트에서 모드 확인 후 처리)
    # Run-all 모드 확인
    save_dual_result \
        "${ITEM_ID}" \
        "${ITEM_NAME}" \
        "${status}" \
        "${diagnosis_result}" \
        "${inspection_summary}" \
        "${command_result}" \
        "" \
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
