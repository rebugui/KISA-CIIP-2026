#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-08
# @Category    : UNIX > 1. 계정 관리
# @Platform    : SOLARIS, LINUX, AIX, HP-UX 등
# @Severity    : (중)
# @Title       : 관리자 그룹에 최소한의 계정 포함
# @Description : 관리자 권한이 있는 그룹(root, wheel 등)에 불필요한 계정 포함 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-08"
ITEM_NAME="관리자 그룹에 최소한의 계정 포함"
SEVERITY="(중)"

# 가이드라인 정보
GUIDELINE_PURPOSE="관리자 그룹에 최소한의 필요 계정만 존재하는지 확인하여 불필요한 권한 남용을 점검하기 위함"
GUIDELINE_THREAT="시스템을 관리하는 root 계정이 속한 그룹은 시스템 운영 파일에 대한 접근 권한이 부여되어 있으므로 해당 관리자 그룹에 속한 계정이 비인가자에게 유출될 경우, 관리자 권한으로 시스템에 접근하여 계정 정보 유출, 환경 설정 파일 및 디렉터리 변조 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 그룹에 불필요한 계정이 등록되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="관리자 그룹에 불필요한 계정이 등록된 경우"
GUIDELINE_REMEDIATION="관리자 그룹에 등록된 계정 확인 후 불필요한 계정 제거하도록 설정"

diagnose() {
    local status="양호"
    diagnosis_result="GOOD"
    local inspection_summary="관리자 그룹에 불필요한 계정이 없습니다."
    local root_members wheel_members root_rc=0 wheel_rc=0 wheel_gid="" wheel_row

    # 1. 데이터 추출
    root_members=$(command_exec grep "^root:" /etc/group | cut -d: -f4) || root_rc=$?
    wheel_row=$(command_exec grep "^wheel:" /etc/group) || wheel_rc=$?
    wheel_members=$(cut -d: -f4 <<< "$wheel_row")
    wheel_gid=$(cut -d: -f3 <<< "$wheel_row")
    local primary="" primary_ok=true
    if ! primary=$(ciip_account_list passwd /etc/passwd | awk -F: -v wheel="$wheel_gid" '
        $1 == "root" || $4 !~ /^[0-9]+$/ { next }
        $4 ~ /^0+$/ && !($1 ":" $3 ~ /^(sync:5|shutdown:6|halt:7|operator:11)$/) {
            print $1 " (기본 GID 0)"
        }
        wheel ~ /^[0-9]+$/ && wheel+0 != 0 && $4+0 == wheel+0 {
            print $1 " (기본 그룹 wheel, GID " wheel ")"
        }
    '); then
        primary_ok=false
    fi

    # 2. 판정 로직: root 그룹에 root 외 계정이 있거나, wheel 그룹에 계정이 있는 경우
    # 현업 가이드에서는 관리자 외 계정 존재 시 '취약'으로 간주하고 소명을 받습니다.
    # root 그룹 멤버를 콤마로 분리하여 root 외 계정 존재 여부 확인
    local has_extra_root_member=false
    if [ -n "$root_members" ]; then
        IFS=',' read -ra members <<< "$root_members"
        for m in "${members[@]}"; do
            m=$(echo "$m" | xargs)  # trim whitespace
            if [ -n "$m" ] && [ "$m" != "root" ]; then
                has_extra_root_member=true
                break
            fi
        done
    fi

    if [[ -n "$(tr ',' '\n' <<< "$wheel_members" | tr -d ' \t' | grep -vx -e root -e '')" ]] ||
       [[ "$has_extra_root_member" == true ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="관리자 그룹에 등록된 계정이 식별되었습니다. 인가된 사용자인지 수동 점검이 필요합니다. (발견: ${root_members:-root}, ${wheel_members:-wheel없음})"
    elif [[ "$primary_ok" != true || -n "$primary" ]]; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="기본 그룹이 관리자 그룹인 계정이 있거나 계정 목록을 확인할 수 없습니다. 인가된 사용자인지 확인하세요."
    elif ! command_value grep -q "^root:" /etc/group 2>/dev/null; then
        status="수동진단"
        diagnosis_result="MANUAL"
        inspection_summary="/etc/group을 읽을 수 없거나 root 그룹 정보가 없습니다. 관리자 그룹 구성원을 확인하세요."
    fi

    local root_note="${root_members:-추가 구성원 없음}" wheel_note="${wheel_members:-추가 구성원 없음}"
    case "$root_rc" in
        0) ;;
        1) root_note="그룹 없음" ;;
        *) root_note="확인 불가 (조회 실패)" ;;
    esac
    case "$wheel_rc" in
        0) ;;
        1) wheel_note="그룹 없음" ;;
        *) wheel_note="확인 불가 (조회 실패)" ;;
    esac
    local display entry primary_list="" primary_count=0
    ciip_display_name display "$root_note"
    local command_result="- root 그룹 구성원 필드(보조): $display"
    ciip_display_name display "$wheel_note"
    command_result+=$'\n'"- wheel 그룹 구성원 필드(보조): $display"
    if [[ -n "$primary" ]]; then
        while IFS= read -r entry; do
            ciip_display_name display "$entry"
            primary_list+=$'\n'"  - $display"
            primary_count=$((primary_count + 1))
        done <<< "$primary"
    fi
    if [[ "$primary_ok" == true ]]; then
        command_result+=$'\n'"- 기본 그룹 확인 대상: ${primary_count}명$primary_list"
    else
        command_result+=$'\n'"- 기본 그룹 확인 대상: 확인 불가 (계정 조회 실패)$primary_list"
    fi

    ciip_account_gate passwd group
    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    
    verify_result_saved "${ITEM_ID}"
}

main() {
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
    if (( EUID != 0 )); then
        source "$SCRIPT_DIR/lib/redhat_limited.sh" || return 1
        redhat_limited_check collect 'root 및 wheel 그룹의 실제 구성원과 기관의 승인 관리자 명단을 대조하세요.' \
            /etc/group /etc/passwd
        return
    fi
    diagnose
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
    exit 0
}

main "$@"
