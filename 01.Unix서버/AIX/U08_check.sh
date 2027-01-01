#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-08
# @Category    : Unix Server
# @Platform    : AIX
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
    # 1. /etc/group 에서 root 그룹 확인 (AIX에서는 root, system 그룹 중요)
    # 가이드라인은 'root' 그룹을 명시 ($U-08 Guide: # chgrpmem -m - <user> root)
    
    local root_group_row=""
    root_group_row=$(command_exec grep "^system:" /etc/group 2>/dev/null || echo "")
    # AIX's 'root' often maps to 'system' group for admin dominance, but 'root' group also exists.
    # Checking both 'root' and 'system' might be safer, but let's stick to 'system' + 'root' or just 'root'?
    # KISA Guide Example: "Step 1) /etc/group 파일에 root 그룹에 포함된 계정 확인"
    # AIX Note in Guide: "AIX uses chgrpmem ... root" -> Implies checking 'root' group.
    
    local root_group_check system_group_check root_rc=0 system_rc=0
    root_group_check=$(command_exec grep "^root:" /etc/group 2>/dev/null) || root_rc=$?
    system_group_check=$(command_exec grep "^system:" /etc/group 2>/dev/null) || system_rc=$?
    
    local is_vulnerable=false
    local vuln_details=""
    
    # Check 'root' group
    if [ -n "$root_group_check" ]; then
        local members=$(echo "$root_group_check" | awk -F: '{print $4}')
        local unauthorized=""
        if [ -n "$members" ]; then
             IFS=',' read -ra ADDR <<< "${members//$newline/,}"
             for user in "${ADDR[@]}"; do
                 user=$(echo "$user" | xargs)
                 if [ -n "$user" ] && [ "$user" != "root" ]; then
                     unauthorized="${unauthorized}${user}, "
                     is_vulnerable=true
                 fi
             done
        fi
        if [ -n "$unauthorized" ]; then
             vuln_details="${vuln_details}[root group] 불필요 계정: ${unauthorized%, }; "
        fi
    fi

    # AIX might rely on 'system' group too. Let's include it for informational completeness but flag 'root' primarily per guide.
    local root_info="${root_group_check//$newline/, }" system_info="${system_group_check//$newline/, }"
    (( root_rc <= 1 )) || root_info="조회 불가"
    (( system_rc <= 1 )) || system_info="조회 불가"
    command_result="- root 그룹: ${root_info:-설정 없음}${newline}- system 그룹: ${system_info:-설정 없음}"

    if [ "$is_vulnerable" = true ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="관리자 그룹 구성원의 승인 여부 확인 필요: ${unauthorized%, }"
    elif (( root_rc > 1 || system_rc > 1 )); then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/group의 관리자 그룹 조회 실패. root와 system 구성원을 확인하세요."
    elif [ ! -r /etc/group ] || [ -z "$system_group_check" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/group의 관리자 그룹(system)을 확인할 수 없음"
    elif [ -n "$(echo "$system_group_check" | awk -F: '{ n=split($4, m, ","); for (i=1; i<=n; i++) { gsub(/[[:space:]]/, "", m[i]); if (m[i] != "" && m[i] != "root") print m[i] } }')" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="관리자 그룹(system)의 구성원이 필요한 계정인지 확인 필요: ${system_group_check}"
    else
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="관리자 그룹(root)에 불필요한 계정이 존재하지 않음"
    fi

    # 결과 저장
    # 기본 GID가 관리자 그룹(0)인 계정은 /etc/group의 구성원 목록에 나타나지 않는다.
    local primary_members="" primary_review=""
    if ! primary_members=$(command_exec awk -F: '!/^[#+-]/ && $4 ~ /^0+$/ && $1 != "root" { printf "%s ", $1 }' /etc/passwd 2>/dev/null) ||
       [ ! -r /etc/passwd ]; then
        primary_review="/etc/passwd를 읽을 수 없어 기본 그룹이 관리자 그룹인 계정을 확인하지 못함"
        command_result+="${newline}- root 외 기본 GID 0 계정: 조회 불가"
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
            if ($1 == "root" || $1 == "system") next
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
        "${command_executed}" \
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
