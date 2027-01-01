#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-10
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 중
# @Title       : 동일한 UID 금지
# @Description : /etc/passwd 파일 내 UID가 동일한 사용자 계정 존재 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

audit_duplicate_local_uids() {
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="/etc/passwd의 로컬 UID 목록을 확인할 수 없습니다."
    local counts
    command_result="- UID 중복: 확인 불가 (/etc/passwd 조회 또는 집계 실패)"

    command_read_files /etc/passwd
    if counts="$(command_exec awk -F: '
        # NIS 계정을 끌어오는 + - 행은 로컬 계정이 아니다.
        $1 ~ /^[+-]/ { external++; next }
        NF != 7 || $1 == "" || $3 !~ /^-?[0-9]+$/ {
            errors[++invalid]="형식 오류 " NR "행: " ($1 == "" ? "(이름 없음)" : $1)
            next
        }
        {
            uid=$3
            # nobody의 -2와 4294967294는 같은 32비트 UID이다.
            if (uid ~ /^-/) uid=sprintf("%.0f", (4294967296+uid)%4294967296)
            sub(/^0+/, "", uid)
            if (uid == "") uid="0"
            if (++seen[uid] == 2) duplicates++
            ids[++total]=uid
            shown[total]=($3 ~ /^-/ ? $3 : uid)
            names[total]=$1
        }
        END {
            printf "%d:%d:%d:%d", total, duplicates, invalid, external
            for (i=1; i<=total; i++)
                if (seen[ids[i]] > 1) printf "\nUID %s: %s", shown[i], names[i]
            for (i=1; i<=invalid; i++) printf "\n%s", errors[i]
        }
    ' /etc/passwd 2>/dev/null)" &&
       [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local total="${BASH_REMATCH[1]}" duplicates="${BASH_REMATCH[2]}" invalid="${BASH_REMATCH[3]}" external="${BASH_REMATCH[4]}"
        printf -v command_result -- '- 로컬 계정 레코드: %s개\n- 중복 UID: %s개\n- 형식 오류: %s건' "$total" "$duplicates" "$invalid"
        if (( duplicates > 0 || invalid > 0 )); then
            local detail shown
            while IFS= read -r detail; do
                ciip_display_name shown "$detail"
                command_result+=$'\n'"  - $shown"
            done <<< "${counts#*$'\n'}"
        fi
        if (( duplicates > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="동일한 숫자 UID를 사용하는 로컬 계정 레코드가 있습니다."
        elif (( total > 0 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/passwd에 중복 UID가 없습니다."
        else
            inspection_summary="/etc/passwd의 레코드 형식과 조회 범위를 확인하세요."
        fi
        (( external == 0 )) || command_result+=$'\n'"- 외부 계정(NIS 항목 ${external}건): 확인하지 않음"
    fi
    command_result+=$'\n- 확인 범위: 로컬 /etc/passwd'

}


ITEM_ID="U-10"
ITEM_NAME="동일한 UID 금지"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="UID가 동일한 사용자 계정을 점검함으로써 타 사용자 계정 소유의 파일 및 디렉터리로의 악의적 접근 예방 및 침해 사고 시 명확한 감사 추적을 하기 위함"
GUIDELINE_THREAT="중복된 UID가 존재할 경우, 시스템은 동일한 사용자로 인식하여 소유자의 권한이 중복되어 불필요한 권한이 부여되며 시스템 로그를 이용한 감사 추적 시 사용자가 구분되지 않는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="동일한 UID로 설정된 사용자 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="동일한 UID로 설정된 사용자 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="동일한 UID를 가진 사용자 계정의 UID를 중복되지 않도록 변경하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================


diagnose() {
    local status="" inspection_summary="" command_result=""
    audit_duplicate_local_uids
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
