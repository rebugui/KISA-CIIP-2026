#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-11
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 하
# @Title       : 사용자 shell 점검
# @Description : 로그인이 불필요한 계정(daemon, bin, sys, adm 등)에 쉘 부여 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_system_account_shells() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 시스템 계정 셸을 확인할 수 없습니다."
    local counts
    command_result="- 시스템 계정 셸: 확인 불가 (/etc/passwd 조회 또는 집계 실패)"

    command_read_files /etc/passwd
    if counts="$(command_exec awk -F: '
        # +나 -로 시작하는 행은 NIS 계정을 더하거나 빼는 행이다.
        /^[+-]/ { nis++; next }
        NF != 7 || $1 == "" || $3 !~ /^-?[0-9]+$/ {
            errors[++invalid]="형식 오류 " NR "행: " ($1 == "" ? "(이름 없음)" : $1)
            next
        }
        { records++ }
        $1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ {
            checked++
            if ($7 !~ /^\/(bin\/false|usr\/bin\/false|sbin\/nologin|usr\/sbin\/nologin|dev\/null)$/)
                detail[++interactive]=$1 ": " ($7 == "" ? "(빈 셸)" : $7)
        }
        END {
            printf "%d:%d:%d:%d:%d", records, checked, interactive, invalid, nis
            for (i=1; i<=interactive; i++) printf "\n%s", detail[i]
            for (i=1; i<=invalid; i++) printf "\n%s", errors[i]
        }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local records="${BASH_REMATCH[1]}" checked="${BASH_REMATCH[2]}"
        local interactive="${BASH_REMATCH[3]}" invalid="${BASH_REMATCH[4]}" nis="${BASH_REMATCH[5]}"
        printf -v command_result -- '- 점검 대상: 시스템 계정 %s개\n- 로그인 차단 셸 미설정: %s개\n- 형식 오류: %s건' "$checked" "$interactive" "$invalid"
        (( nis == 0 )) || command_result+=$'\n'"- NIS 행(+·-로 시작): ${nis}건"
        if (( interactive > 0 || invalid > 0 )); then
            local detail shown
            while IFS= read -r detail; do
                ciip_display_name shown "$detail"
                command_result+=$'\n'"  - $shown"
            done <<< "${counts#*$'\n'}"
        fi
        if (( interactive > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="로그인이 불필요한 시스템 계정에 로그인 차단 셸이 설정되지 않았습니다."
        elif (( invalid == 0 && nis > 0 )); then
            inspection_summary="/etc/passwd에 NIS 계정을 더하거나 빼는 행이 있습니다. NIS로 제공되는 시스템 계정의 셸을 확인하세요."
        elif (( records > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="가이드 지정 로컬 시스템 계정에 로그인 차단 셸이 적용되어 있습니다."
        fi
    fi
    command_result+=$'\n- 확인 범위: 로컬 /etc/passwd의 가이드 지정 시스템 계정'

}


ITEM_ID="U-11"
ITEM_NAME="사용자 shell 점검"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="로그인이 불필요한 계정에 부여된 쉘을 제거하여, 로그인이 필요하지 않은 계정을 통한 시스템 명령어를 실행하지 못하게 하기 위함"
GUIDELINE_THREAT="로그인이 불필요한 계정에 쉘이 부여될 경우, 비인가자가 해당 기본 계정으로 시스템에 접근 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여된 경우"
GUIDELINE_CRITERIA_BAD="로그인이 필요하지 않은 계정에 /bin/false(/sbin/nologin)쉘이 부여되지 않은 경우"
GUIDELINE_REMEDIATION="로그인이 필요하지 않은 계정에 대해 /bin/false(/sbin/nologin)쉘부여 설정"

# ============================================================================
# 진단 함수
# ============================================================================


diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_system_account_shells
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
