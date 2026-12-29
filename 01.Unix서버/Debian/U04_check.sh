#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-29
# ============================================================================
# [점검 항목 상세]
# @ID          : U-04
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 비밀번호 파일 보호
# @Description : /etc/passwd 비밀번호 필드가 'x'인지 확인 (쉐도우 비밀번호)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-04"
ITEM_NAME="비밀번호 파일 보호"
SEVERITY="상"

# 가이드라인 정보 (Spaces added for readability)
GUIDELINE_PURPOSE="일부 오래된 시스템의 경우 /etc/passwd 파일에 비밀번호가 평문으로 저장되므로 사용자 계정 비밀번호가 암호화되어 저장되어 있는지 점검하여 비인가자의 비밀번호 파일 접근 시에도 사용자 계정 비밀번호가 안전하게 관리되고 있는지 확인하기 위함"
GUIDELINE_THREAT="사용자 계정 비밀번호가 저장된 파일이 유출 또는 탈취 시 평문으로 저장된 비밀번호 정보가 노출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="쉐도우 비밀번호를 사용하거나, 비밀번호를 암호화하여 저장하는 경우"
GUIDELINE_CRITERIA_BAD="쉐도우 비밀번호를 사용하지 않고, 비밀번호를 암호화하여 저장하지 않는 경우"
GUIDELINE_REMEDIATION="비밀번호 암호화 저장· 관리 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="/etc/passwd의 비밀번호 필드 상태를 확인할 수 없습니다."
    local command_result="- /etc/passwd 비밀번호 필드: 확인 불가 (파일 조회 또는 분류 실패)"
    local counts row display empty_rows="" exposed_rows="" malformed_rows=""

    if counts="$(command_exec awk -F: '
        NF != 7 || !$1 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ {
            print "M" NR "행" (NF == 7 && $1 != "" ? " " $1 : "")
            malformed++; next
        }
        { total++ }
        $2 == "" { print "E" $1; empty++; next }
        $2 != "x" && $2 != "*" && $2 != "!" && $2 != "!!" && $2 !~ /^\$[0-9a-z]+\$.+\$[.\/0-9A-Za-z]+$/ { print "X" $1; exposed++ }
        END { printf "%d:%d:%d:%d", total, empty, exposed, malformed }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "${counts##*$'\n'}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local total="${BASH_REMATCH[1]}" empty="${BASH_REMATCH[2]}"
        local exposed="${BASH_REMATCH[3]}" malformed="${BASH_REMATCH[4]}"
        while IFS= read -r row; do
            ciip_display_name display "${row:1}"
            case "$row" in
                E*) empty_rows+=$'\n'"  - $display" ;;
                X*) exposed_rows+=$'\n'"  - $display" ;;
                M*) malformed_rows+=$'\n'"  - /etc/passwd:$display" ;;
            esac
        done <<< "$counts"
        printf -v command_result -- '- %s: %s\n' "계정 레코드" "${total}개" "빈 비밀번호 필드" "${empty}개$empty_rows" \
            "보호 표식·해시 외 값" "${exposed}개$exposed_rows" "형식 오류" "${malformed}개$malformed_rows" \
            "/etc/shadow" "$(if [[ -f /etc/shadow ]]; then echo 있음; else echo 없음; fi)"
        command_result="${command_result%$'\n'}"
        if (( empty || exposed )) || [[ ! -f /etc/shadow ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="비밀번호 필드가 비어 있거나 보호 표식이 아니거나 /etc/shadow가 없습니다."
        elif (( total > 0 && malformed == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/shadow가 존재하며 /etc/passwd의 비밀번호 필드는 분리 또는 잠금 표식으로 설정되어 있습니다."
        fi
    fi

    # 결과 저장 (통합형 인자 사용)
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
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    check_disk_space
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"
    return 0
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
