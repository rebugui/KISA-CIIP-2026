#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-07
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 불필요한 계정 제거
# @Description : 불필요한 기본 계정 및 장기 미사용 계정(90일 이상) 존재 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-07"
ITEM_NAME="불필요한 계정 제거"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="불필요한 계정이 존재하는지 점검하여 관리되지 않은 계정에 의한 침입에 대비하는지 확인하기 위함"
GUIDELINE_THREAT="로그인이 가능하고 현재 사용하지 않는 불필요한 계정은 사용 중인 계정보다 상대적으로 관리가 취약하여 공격자의 목표가 되어 계정이 탈취될 수 있는 위험이 존재함(퇴직, 전직, 휴직 등의 사유 발생 시 즉시 권한을 회수하는 것을 권고 함)"
GUIDELINE_CRITERIA_GOOD="불필요한 계정이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="시스템에 존재하는 계정 확인 후 불필요한 계정 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="계정의 업무상 필요 여부를 승인된 계정 목록과 대조하세요."
    local command_result="- 로컬 로그인 셸 계정: 확인 불가 (/etc/passwd 조회 실패)"
    local accounts recent output candidates account display inactive=""

    if accounts="$(command_exec awk -F: 'NF == 7 && $1 != "" && $7 !~ /(^|\/)(nologin|false)$/ { print $1 }' /etc/passwd 2>/dev/null)"; then
        candidates="$(awk 'NF { n++ } END { print n+0 }' <<< "$accounts")"
        command_result="- 로컬 로그인 셸 계정: ${candidates}개"
        while IFS= read -r account; do
            [[ -n "$account" ]] || continue
            ciip_display_name display "$account"
            command_result+=$'\n'"  - $display"
        done <<< "$accounts"
        if [[ -r /var/log/lastlog ]] && output="$(command_exec LC_ALL=C lastlog -t 90 2>/dev/null)"; then
            recent="$(awk 'NR > 1 && NF { print $1 }' <<< "$output")"
            local without_recent=0
            while IFS= read -r account; do
                [[ -n "$account" ]] || continue
                if ! grep -Fxq -- "$account" <<< "$recent"; then
                    without_recent=$((without_recent + 1))
                    ciip_display_name display "$account"
                    inactive+=$'\n'"  - $display"
                fi
            done <<< "$accounts"
            command_result+=$'\n'"- 최근 90일 로그인 기록 없는 계정: ${without_recent}개$inactive"
            inspection_summary="로그인 기록이 확인되지 않은 계정과 시스템 서비스 계정의 업무상 필요 여부를 승인 목록과 대조하세요."
        else
            command_result+=$'\n'"- 최근 로그인 기록: 확인 불가 (lastlog 조회 실패)"
        fi
    fi

    local approved="${CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS:-}" comparison
    if [[ -n "$approved" ]]; then
        [[ "$approved" == /* ]] || approved="$PWD/$approved"
        if [[ -f "$approved" && -r "$approved" ]] &&
           comparison="$(command_exec awk -F: '
                FILENAME == ARGV[1] {
                    sub(/\r$/, "")
                    if ($0 == "") next
                    if ($0 ~ /[[:space:]:]/) invalid++
                    else approved[$0] = 1
                    entries++
                    next
                }
                NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ || seen[$1]++ { invalid++; next }
                { accounts++; if (!($1 in approved)) names[++missing]=$1 }
                END {
                    if (invalid || !entries || !accounts) exit 1
                    printf "%d:%d", accounts, missing
                    for (i=1; i<=missing; i++) printf "\n%s", names[i]
                }
           ' "$approved" /etc/passwd 2>/dev/null)" &&
           [[ "${comparison%%$'\n'*}" =~ ^([0-9]+):([0-9]+)$ ]]; then
            local total="${BASH_REMATCH[1]}" missing="${BASH_REMATCH[2]}"
            command_result+=$'\n'"- 승인 목록과 대조한 로컬 계정: ${total}개"$'\n'"- 승인 목록에 없는 로컬 계정: ${missing}개"
            if (( missing )); then
                while IFS= read -r account; do
                    ciip_display_name display "$account"
                    command_result+=$'\n'"  - $display"
                done <<< "${comparison#*$'\n'}"
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="기관의 승인 목록에 없는 로컬 계정이 있습니다."
            else
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="모든 로컬 계정이 기관의 승인 목록에 포함되어 있습니다."
            fi
        else
            command_result+=$'\n'"- 승인 목록 대조: 확인 불가 (${approved})"
            inspection_summary="승인 목록 또는 로컬 계정 파일을 확인할 수 없습니다. 승인 계정명을 한 줄에 하나씩 지정하세요."
        fi
    fi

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
