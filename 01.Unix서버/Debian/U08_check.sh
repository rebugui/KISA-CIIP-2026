#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-08
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 중
# @Title       : 관리자 그룹에 최소한의 계정 포함
# @Description : 시스템 관리자 그룹(root)에 불필요한 계정이 포함되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-08"
ITEM_NAME="관리자 그룹에 최소한의 계정 포함"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 그룹에 최소한의 필요 계정만 존재하는지 확인하여 불필요한 권한 남용을 점검하기 위함"
GUIDELINE_THREAT="시스템을 관리하는 root 계정이 속한 그룹은 시스템 운영 파일에 대한 접근 권한이 부여되어 있으므로 해당 관리자 그룹에 속한 계정이 비인가자에게 유출될 경우, 관리자 권한으로 시스템에 접근하여 계정 정보 유출, 환경 설정 파일 및 디렉터리 변조 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 그룹에 불필요한 계정이 등록되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="관리자 그룹에 불필요한 계정이 등록된 경우"
GUIDELINE_REMEDIATION="관리자 그룹에 등록된 계정 확인 후 불필요한 계정 제거하도록 설정"

# ============================================================================
# 진단 함수
# ============================================================================

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="로컬 관리자 그룹의 구성원을 확인할 수 없습니다."
    local command_result="- GID 0 그룹 구성원: 확인 불가 (/etc/passwd 또는 /etc/group 조회 실패)" counts
    command_none "/etc/passwd 또는 /etc/group을 읽을 수 없음"

    if [[ -r /etc/passwd && -r /etc/group ]] && counts="$(command_exec awk -F: '
        function member(name, kind) {
            if (!(name in members)) order[++total]=name
            if (!seen[name,kind]++) members[name]=members[name] (members[name] ? ", " : "") kind
        }
        FILENAME == ARGV[1] {
            if (NF != 4 || $3 !~ /^[0-9]+$/) { invalid++; next }
            if ($3 !~ /^0+$/) next
            groups++
            if ($1 == "root") root_group++
            count=split($4, names, ",")
            for (i=1; i<=count; i++)
                if (names[i] != "" && names[i] != "root") member(names[i], "보조 그룹 " $1)
            next
        }
        NF != 7 || $4 !~ /^[0-9]+$/ { invalid++; next }
        $4 ~ /^0+$/ && $1 != "root" { member($1, "기본 GID 0") }
        END {
            printf "%d:%d:%d:%d", groups, root_group, total, invalid
            for (i=1; i<=total; i++) printf "\n%s (%s)", order[i], members[order[i]]
        }
    ' <(ciip_account_list group /etc/group) <(ciip_account_list passwd /etc/passwd) 2>/dev/null)" &&
       [[ "${counts%%$'\n'*}" =~ ^([0-9]+):([0-9]+):([0-9]+):([0-9]+)$ ]]; then
        local groups="${BASH_REMATCH[1]}" root_group="${BASH_REMATCH[2]}"
        local members="${BASH_REMATCH[3]}" invalid="${BASH_REMATCH[4]}"
        command_result="- 로컬 GID 0 그룹: ${groups}개"$'\n'"- root 외 기본·보조 구성원: ${members}명"
        if (( members > 0 )); then
            local entry display
            while IFS= read -r entry; do
                ciip_display_name display "$entry"
                command_result+=$'\n'"  - $display"
            done <<< "${counts#*$'\n'}"
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="로컬 GID 0 그룹에 root 외 구성원이 있습니다. 기관이 승인한 관리자인지 확인하고 불필요한 계정은 제거하세요."
        elif (( groups == 1 && root_group == 1 && invalid == 0 )); then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="로컬 root 그룹에 root 외 기본·보조 구성원이 없습니다."
        fi
        command_result+=$'\n'"- 형식 오류 레코드: ${invalid}건"
    fi

    # 결과 저장
    ciip_account_gate passwd group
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
