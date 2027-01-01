#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-08
# @Category    : Unix Server
# @Platform    : HP-UX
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
    diagnosis_result="unknown"
    local status="미진단"
    local inspection_summary=""
    local command_result=""
    local command_executed=""
    local newline=$'\n'

    # 진단 로직 구현
    # 1. /etc/group 에서 root 그룹(GID 0) 행 추출
    local root_group_row=""
    local group_rc=0
    root_group_row=$(command_exec grep "^root:" /etc/group 2>/dev/null) || group_rc=$?

    local is_vulnerable=false
    local vuln_details=""
    local members=""

    if [ -n "$root_group_row" ]; then
        # Parse members (4th field)
        members=$(echo "$root_group_row" | awk -F: '{print $4}')
        
        local unauthorized_users=""
        
        if [ -n "$members" ]; then
            IFS=',' read -ra ADDR <<< "${members//$newline/,}"
            for user in "${ADDR[@]}"; do
                # Trim whitespace
                user=$(echo "$user" | xargs)
                if [ -n "$user" ] && [ "$user" != "root" ]; then
                    # Any user other than 'root' in root group is potentially suspicious
                    unauthorized_users="${unauthorized_users}${user}, "
                    is_vulnerable=true
                fi
            done
        fi
        
        if [ "$is_vulnerable" = true ]; then
            vuln_details="root 그룹에 불필요한 계정 존재: ${unauthorized_users%, }"
        fi
    else
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="root 그룹 설정을 확인할 수 없음 (/etc/group)"
    fi

    command_result="- root 그룹: ${root_group_row//$'\n'/$'\n'- root 그룹: }"
    if [[ -z "$root_group_row" ]]; then
        if [[ "$group_rc" == 1 ]]; then command_result+="설정 없음"; else command_result+="확인 불가 (/etc/group 조회 실패)"; fi
    fi

    # 최종 판정
    if [ "$diagnosis_result" != "MANUAL" ]; then
        if [ "$is_vulnerable" = true ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="관리자 그룹 구성원의 승인 여부 확인 필요: ${unauthorized_users%, }"
        else
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="관리자 그룹(root)에 불필요한 계정이 존재하지 않음"
        fi
    fi

    # 결과 저장
    # 기본 GID가 관리자 그룹(0)인 계정은 /etc/group의 구성원 목록에 나타나지 않는다.
    local primary_members="" primary_review=""
    if ! primary_members=$(command_exec awk -F: '!/^[#+-]/ && $4 ~ /^0+$/ && $1 != "root" { printf "%s ", $1 }' /etc/passwd 2>/dev/null) ||
       [ ! -r /etc/passwd ]; then
        primary_review="/etc/passwd를 읽을 수 없어 기본 그룹이 관리자 그룹인 계정을 확인하지 못함"
        command_result+="${newline}- 기본 GID 0 계정: 확인 불가 (/etc/passwd 조회 실패)"
    elif [ -n "$primary_members" ]; then
        primary_review="기본 그룹(GID 0)이 관리자 그룹인 계정의 필요 여부 확인: ${primary_members% }"
        command_result+="${newline}- root 외 기본 GID 0 계정: ${primary_members% }"
    else
        command_result+="${newline}- root 외 기본 GID 0 계정: 없음"
    fi
    if [[ "$diagnosis_result" == GOOD && -n "$primary_review" ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="$primary_review"
    fi

    # 관리자 그룹과 숫자 GID가 같은 다른 로컬 그룹도 대조한다.
    local alias_members="" alias_review="" alias_row alias_display
    if ! alias_members=$(command_exec awk -F: '
        /^[[:space:]]*([#+-]|$)/ { next }
        NF != 4 || $1 == "" || $3 !~ /^[0-9]+$/ { bad=1; next }
        $3 ~ /^0+$/ {
            if ($1 == "root") next
            n=split($4, members, ",")
            for (i=1; i<=n; i++) {
                user=members[i]
                gsub(/^[[:space:]]+|[[:space:]]+$/, "", user)
                if (user != "" && user != "root" && !seen[$1,user]++)
                    print user " (보조 그룹 " $1 ", GID 0)"
            }
        }
        END { if (bad) exit 1 }
    ' /etc/group 2>/dev/null); then
        alias_review="/etc/group에서 GID 0 그룹 구성원을 확인할 수 없습니다."
        command_result+=$'\n- GID 0 보조 그룹: 확인 불가'
    fi
    if [[ -n "$alias_members" ]]; then
        while IFS= read -r alias_row; do
            ciip_display_name alias_display "$alias_row"
            command_result+=$'\n'"- $alias_display"
        done <<< "$alias_members"
        alias_review="GID 0 보조 그룹 구성원의 승인 여부를 확인하세요."
    fi
    if [[ "$diagnosis_result" == GOOD && -n "$alias_review" ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="$alias_review"
    fi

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
