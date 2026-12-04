#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-04-20
# ============================================================================
# [점검 항목 상세]
# @ID          : U-11
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (하)
# @Title       : 사용자 Shell 점검
# @Description : 로그인이 불필요한 계정(adm, sys, daemon 등)에 쉘 부여 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"

audit_system_account_shells() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 시스템 계정 셸을 확인할 수 없습니다."
    local counts
    command_executed="/etc/passwd의 가이드 지정 시스템 계정 셸 분류"

    if counts="$(awk -F: '
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid++; next }
        { records++ }
        $1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ {
            checked++
            if ($7 !~ /^\/(bin\/false|usr\/bin\/false|sbin\/nologin|usr\/sbin\/nologin|dev\/null)$/)
                interactive++
        }
        END { printf "%d:%d:%d:%d", records, checked, interactive, invalid }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "$counts" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local records="${BASH_REMATCH[1]}" checked="${BASH_REMATCH[2]}"
        local interactive="${BASH_REMATCH[3]}" invalid="${BASH_REMATCH[4]}"
        command_result="가이드 지정 시스템 계정 ${checked}개, 로그인 차단 셸 미설정 ${interactive}개, 형식 오류 ${invalid}건"
        if (( interactive > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="로그인이 불필요한 시스템 계정에 로그인 차단 셸이 설정되지 않았습니다."
        elif (( records > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="가이드 지정 로컬 시스템 계정에 로그인 차단 셸이 적용되어 있습니다."
        fi
    fi

}


ITEM_ID="U-11"
ITEM_NAME="사용자 Shell 점검"
SEVERITY="(하)"

# 가이드라인 정보
GUIDELINE_PURPOSE="로그인이 불필요한 계정에 부여된 쉘을 제거하여, 로그인이 필요하지 않은 계정을 통한 시스템 명령어를 실행하지 못하게 하기 위함"
GUIDELINE_THREAT="로그인이 불필요한 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여되지 않은 경우"
GUIDELINE_REMEDIATION="로그인이 필요하지 않은 계정에 대해 /bin/false(/sbin/nologin)쉘부여 설정"


diagnose() {
    local status="" inspection_summary="" command_result="" command_executed=""
    audit_system_account_shells
    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "${command_executed}" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
    return 0
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check local '/etc/passwd에서 가이드 지정 시스템 계정의 실제 로그인 셸을 확인하세요.' \
            /etc/passwd
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
