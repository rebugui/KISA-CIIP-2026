#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-09
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 하
# @Title       : 계정이 존재하지 않는 GID 금지
# @Description : 시스템에 불필요한 그룹(계정이 없고 멤버도 없는 orphan 그룹)이 존재하는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-09"
ITEM_NAME="계정이 존재하지 않는 GID 금지"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="시스템에 불필요한 그룹이 존재하는지 점검하여 불필요한 그룹의 소유권으로 설정된 파일의 노출로 인해 발생할 수 있는 위험에 대해 대비를 하기 위함"
GUIDELINE_THREAT="계정이 존재하지 않거나 불필요한 그룹이 존재하는 경우, 해당 그룹의 소유로 설정된 파일을 통한 권한 남용 또는 의도치 않은 권한 부여, 보안 감사 및 관리의 어려움 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="시스템 관리나 운용에 불필요한 그룹이 제거된 경우"
GUIDELINE_CRITERIA_BAD="시스템 관리나 운용에 불필요한 그룹이 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 그룹이 존재하는 경우 관리자와 검토하여 제거하도록 설정 ※ /etc/group 파일과 /etc/passwd 파일을 비교하여 점검하기를 권고 함"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 계정과 그룹을 조회할 수 없습니다."
    local command_result="- 로컬 그룹: 확인 불가 (/etc/passwd 또는 /etc/group 조회 실패)" counts

    local group display
    command_read_files /etc/passwd /etc/group
    if counts="$(command_exec awk -F: '
        FILENAME == ARGV[1] {
            if (NF != 7 || $1 == "" || $4 !~ /^[0-9]+$/) { invalid++; next }
            accounts[$1]=1
            primary[$4+0]=1
            next
        }
        NF != 4 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid++; next }
        {
            groups++
            if ($3+0 in primary) next
            n=split($4, members, ",")
            for (i=1; i<=n; i++) if (members[i] in accounts) next
            names[++candidates]=$1
        }
        END {
            if (invalid || !groups) exit 1
            printf "%d:%d", groups, candidates
            for (i=1; i<=candidates; i++) printf "\n%s", names[i]
        }
    ' /etc/passwd /etc/group 2>/dev/null)" &&
       [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+)$ ]]; then
        command_result="- 로컬 그룹: ${BASH_REMATCH[1]}개"$'\n'"- 로컬 기본·보조 구성원이 없는 그룹: ${BASH_REMATCH[2]}개"
        if (( BASH_REMATCH[2] )); then
            while IFS= read -r group; do
                ciip_display_name display "$group"
                command_result+=$'\n'"  - $display"
            done <<< "${counts#*$'\n'}"
        fi
        inspection_summary="구성원이 확인되지 않은 그룹의 서비스 사용 여부, 파일 소유권 및 외부 계정 연결을 기관 기준과 대조하세요."
    fi

    local approved="${CIIP_UNIX_APPROVED_LOCAL_GROUPS:-}" comparison
    if [[ -n "$approved" ]]; then
        [[ "$approved" == /* ]] || approved="$PWD/$approved"
        if [[ -f "$approved" && -r "$approved" ]] &&
           comparison="$(command_exec awk -F: '
                FILENAME == ARGV[1] {
                    sub(/\r$/, "")
                    if ($0 == "") next
                    if ($0 ~ /[[:space:]:]/) invalid++
                    else { approved[$0]=1; entries++ }
                    next
                }
                NF != 4 || $1 == "" || $3 !~ /^[0-9]+$/ || seen[$1]++ { invalid++; next }
                { groups++; if (!($1 in approved)) names[++missing]=$1 }
                END {
                    if (invalid || !groups || !entries) exit 1
                    printf "%d:%d", groups, missing
                    for (i=1; i<=missing; i++) printf "\n%s", names[i]
                }
           ' "$approved" /etc/group 2>/dev/null)" &&
           [[ "${comparison%%$'\n'*}" =~ ^([0-9]+):([0-9]+)$ ]]; then
            local total="${BASH_REMATCH[1]}" missing="${BASH_REMATCH[2]}"
            command_result+=$'\n'"- 승인 목록과 대조한 로컬 그룹: ${total}개"$'\n'"- 승인 목록에 없는 로컬 그룹: ${missing}개"
            if (( missing )); then
                while IFS= read -r group; do
                    ciip_display_name display "$group"
                    command_result+=$'\n'"  - $display"
                done <<< "${comparison#*$'\n'}"
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="기관의 승인 목록에 없는 로컬 그룹이 있습니다."
            else
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="모든 로컬 그룹이 기관의 승인 목록에 포함되어 있습니다."
            fi
        else
            command_result+=$'\n'"- 승인 목록 대조: 확인 불가 (${approved})"
            inspection_summary="승인 목록 또는 로컬 그룹 파일을 확인할 수 없습니다. 승인 그룹명을 한 줄에 하나씩 지정하세요."
        fi
    fi

    # 결과 저장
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
