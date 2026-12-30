#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-05
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : root 이외의 UID가 '0' 금지
# @Description : UID 0인 계정이 root만 있는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-05"
ITEM_NAME="root 이외의 UID가 '0' 금지"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="root 계정과 동일한 UID가 존재하는지 점검하여 root 권한이 일반 사용자 계정이나 비인가자의 접근 위협에 안전하게 보호되고 있는지 확인하기 위함"
GUIDELINE_THREAT="root 계정과 동일한 UID가 설정되어 있는 일반 사용자 계정도 root 권한을 부여받아 관리자가 실행할 수 있는 모든 작업이 가능한 위험이 존재함(서비스 시작, 중지, 재부팅, root 권한 파일 편집 등) root 계정과 동일한 UID를 사용하므로 사용자 감사 추적 시 어려움 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="root 계정과 동일한 UID를 갖는 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="root 계정과 동일한 UID를 갖는 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="UID가 0으로 설정된 계정을 0 이외의 중복되지 않은 UID로 변경 또는 불필요한 계정인 경우 제거하도록 설정 (사용 중인 계정인 경우 명령어를 통한 조치가 적용되지 않을 수 있으므로 /etc/passwd 파일을 통해 변경)"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    # 진단 로직 구현
    # UID 0인 계정이 root만 있는지 확인 (HP-UX /etc/passwd)
    
    local uid_zero_accounts=""
    local non_root_uid_zero=false
    local malformed=""
    
    # /etc/passwd에서 UID 0인 계정 찾기(NIS 계정을 끌어오는 + - 행은 로컬 계정이 아니다)
    local raw_output=$(awk -F: '$1 !~ /^[+-]/ && $3 ~ /^0+$/ {print $1 ":" $3}' <(ciip_account_list passwd /etc/passwd) 2>/dev/null)
    
    command_result="- UID 0 계정: ${raw_output//$'\n'/, }"
    [[ -n "$raw_output" ]] || command_result="- UID 0 계정: 확인 불가 (조회 결과 없음)"
    command_none "/etc/passwd 파일을 읽을 수 없음"

    if [ -z "$raw_output" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/passwd 파일에서 UID 0 계정을 찾을 수 없음"
    else
        local uid_zero_count=0
        local non_root_list=""
        
        while IFS= read -r line; do
            if [ -n "$line" ]; then
                uid_zero_count=$((uid_zero_count + 1))
                local username=$(echo "$line" | cut -d: -f1)
                
                if [ "$username" != "root" ]; then
                    non_root_uid_zero=true
                    non_root_list="${non_root_list}${username}, "
                fi
            fi
        done <<< "$raw_output"
        
        if [ "$non_root_uid_zero" = true ]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="root 외 UID 0인 계정 존재: ${non_root_list%, }"
        elif ! malformed=$(command_exec awk -F: '/^[[:space:]]*([#+-]|$)/ {next} $3 !~ /^-?[0-9]+$/ {print $1}' /etc/passwd 2>/dev/null) ||
             [ -n "$malformed" ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="UID를 확인할 수 없는 /etc/passwd 행이 있음: ${malformed}"
            command_result+="${newline}- UID 형식 오류: ${malformed//$'\n'/, }"
            [[ -n "$malformed" ]] || command_result+="확인 불가 (조회 실패)"
        else
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="UID 0인 계정이 root만 존재함"
        fi
    fi

    # 크로스 플랫폼 참고
    # ※ HP-UX: /etc/passwd (동일)

    # 결과 저장
    ciip_account_gate passwd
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

    verify_result_saved "${ITEM_ID}"

    return 0
}

# ============================================================================
# 메인 실행
# ============================================================================

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
