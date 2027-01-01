#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-09
# @Category    : Unix Server
# @Platform    : HP-UX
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
    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local newline=$'\n'

    # 진단 로직 구현
    local orphan_groups=""
    local orphan_count=0
    local raw_output=""
    
    # GID Threshold (HP-UX often starts users at 100 or 200. Using 100 to be comprehensive)

    # 1. Collect Used GIDs from passwd
    local used_gids
    local read_failed=false
    if [ ! -r /etc/passwd ] || [ ! -r /etc/group ]; then
        read_failed=true
    fi
    # 주석과 NIS 행은 계정이 아니므로 뺀다.
    used_gids=$(command_exec awk -F: '!/^[#+-]/ && $4 ~ /^-?[0-9]+$/ {
        sign=($4 ~ /^-/ ? "-" : "")
        sub(/^-?0*/, "", $4)
        print sign ($4 == "" ? "0" : $4)
    }' /etc/passwd 2>/dev/null | sort -u) || read_failed=true
    local account_names group_rows
    account_names=$(command_exec awk -F: '!/^[#+-]/ { print $1 }' /etc/passwd 2>/dev/null) || read_failed=true

    # 2. Check each group in /etc/group
    if [ "$read_failed" = false ] && group_rows=$(command_exec cat /etc/group 2>/dev/null); then
        while IFS=: read -r group_name group_pass group_gid group_members || [[ -n "$group_name" ]]; do
            case "$group_name" in ''|\#*|+*|-*) continue ;; esac

            local note=""
            if [[ ! "$group_gid" =~ ^(-?)0*([0-9]+)$ ]]; then
                note="GID 형식 오류"
            elif [[ $'\n'"$used_gids"$'\n' != *$'\n'"${BASH_REMATCH[1]}${BASH_REMATCH[2]}"$'\n'* ]]; then
                note="기본 그룹으로 쓰는 계정 없음"
                if [ -n "$group_members" ]; then
                    local member missing="" unchecked=""
                    local -a member_list=()
                    IFS=',' read -r -a member_list <<< "$group_members"
                    for member in ${member_list[@]+"${member_list[@]}"}; do
                        if grep -qxF -e "$member" <<< "$account_names"; then
                            continue
                        elif [[ $? == 1 ]]; then
                            missing="${missing}${member} "
                        else
                            unchecked="${unchecked}${member} "
                        fi
                    done
                    [ -z "$missing" ] || note="${note}, /etc/passwd에 없는 구성원: ${missing% }"
                    [ -z "$unchecked" ] || note="${note}, /etc/passwd 구성원 대조 실패: ${unchecked% }"
                else
                    note="${note}, 구성원 없음"
                fi
            fi

            if [ -n "$note" ]; then
                orphan_groups="${orphan_groups}${group_name}(${group_gid}), "
                raw_output+="- ${group_name} (GID ${group_gid}): ${note}${newline}"
                ((orphan_count++)) || true
            fi
        done <<< "$group_rows"
    else
        read_failed=true
    fi

    if [ "$read_failed" = true ]; then
        command_result="- 그룹 사용 여부: 확인 불가 (/etc/passwd 또는 /etc/group 읽기 실패)"
    elif [ -n "$raw_output" ]; then
        command_result="- 확인 대상 그룹: ${orphan_count}개${newline}${raw_output%$'\n'}"
    else
        command_result="- 기본 그룹 사용 여부: 모든 그룹을 계정의 기본 그룹으로 사용"
    fi

    command_result+="${newline}- 확인 범위: 로컬 /etc/passwd 및 /etc/group"

    if [ "$read_failed" = true ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/passwd 또는 /etc/group을 읽을 수 없어 확인하지 못함"
    elif [ "$orphan_count" -gt 0 ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="관리자 검토가 필요한 그룹 ${orphan_count}개: ${orphan_groups%, }"
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="계정이 존재하지 않는 GID(불필요한 그룹)가 존재하지 않음"
    fi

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
