#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-13
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (중)
# @Title       : 안전한 비밀번호 암호화 알고리즘 사용
# @Description : 안전한 비밀번호 암호화 알고리즘을 사용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

source "${SCRIPT_DIR}/lib/linux_password_algorithms.sh"


ITEM_ID="U-13"
ITEM_NAME="안전한 비밀번호 암호화 알고리즘 사용"
SEVERITY="(중)"

# 가이드라인 정보
GUIDELINE_PURPOSE="안전한 비밀번호 암호화 알고리즘을 사용하여 사용자 계정 정보를 보호하기 위함"
GUIDELINE_THREAT="취약한 비밀번호 암호화 알고리즘을 사용할 경우, 노출된 계정에 대해 비인가자가 암호 복호화 공격을 통해 비밀번호를 획득할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="취약한 비밀번호 암호화 알고리즘을 사용하는 경우"
GUIDELINE_REMEDIATION="SHA-2 이상의 안전한 비밀번호 암호화 알고리즘 적용 설정"


diagnose() {
    local status="수동진단" inspection_summary="" command_result=""
    audit_linux_password_algorithms "/etc/pam.d/system-auth"

    if [[ "$diagnosis_result" == GOOD ]]; then
        local inline_weak="" inline_review=""
        if ! inline_weak="$(command_exec LC_ALL=C awk -F: "$linux_safe_hash_awk"'
            /^[#+-]/ { next }
            $2 ~ /^[$](1|md5|2[aby]?)[$,]/ || (length($2) == 13 && $2 ~ /^[.\/0-9A-Za-z]+$/) { printf "%s ", $1; next }
            $2 != "" && $2 != "x" && $2 !~ /^[!*]/ && !safe_hash($2) { review = review $1 " " }
            END { print ":" review }
        ' /etc/passwd 2>/dev/null)"; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/passwd의 비밀번호 필드를 확인하지 못함"
            command_result+=$'\n- /etc/passwd 취약한 해시 계정: 확인 불가 (조회 실패)'
        elif inline_review="${inline_weak#*:}" inline_weak="${inline_weak%%:*}"; [[ -n "$inline_weak" ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="/etc/passwd에 취약한 알고리즘의 해시가 저장된 계정: ${inline_weak% }"
            command_result+=$'\n'"- /etc/passwd 취약한 해시 계정: ${inline_weak% }"
        elif [[ -n "$inline_review" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/passwd에 안전한 해시인지 확인되지 않은 비밀번호가 저장된 계정: ${inline_review% }"
            command_result+=$'\n'"- /etc/passwd 형식 추가 확인 계정: ${inline_review% }"
        else
            command_result+=$'\n- /etc/passwd 취약한 해시 계정: 없음'
        fi
    else
        command_result+=$'\n- 확인 범위: 앞선 알고리즘 점검이 양호일 때만 /etc/passwd 추가 조회'
    fi

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
