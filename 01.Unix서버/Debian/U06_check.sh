#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-06
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 사용자 계정 su 기능 제한
# @Description : su 명령어를 특정 그룹에 속한 사용자만 사용할 수 있도록 제한되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/account_sources.sh"

ITEM_ID="U-06"
ITEM_NAME="사용자 계정 su 기능 제한"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="su 관련 그룹만 su 명령어 사용 권한이 부여되어 있는지 점검하여 su 그룹에 포함되지 않은 일반 사용자의 su 명령 사용을 원천적으로 차단하는지 확인하기 위함"
GUIDELINE_THREAT="무분별한 사용자 변경으로 타 사용자 소유의 파일을 변경할 수 있으며 root 계정으로 변경하는 경우 관리자 권한을 획득할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="su 명령어를 특정 그룹에 속한 사용자만 사용하도록 제한된 경우 ※일반 사용자 계정 없이 root 계정만 사용하는 경우 su 명령어 사용 제한 불필요"
GUIDELINE_CRITERIA_BAD="su 명령어를 모든 사용자가 사용하도록 설정된 경우"
GUIDELINE_REMEDIATION="PAM 모듈 설정 또는 su 명령어 허용 그룹 생성 후 su 명령어 일반 사용자 권한 제거하도록 설정"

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
    # Debian: /etc/pam.d/su 파일 설정 확인 (pam_wheel.so)
    
    local pam_file="/etc/pam.d/su"
    local su_bin="/usr/bin/su" # or /bin/su
    if [ ! -f "$su_bin" ]; then su_bin="/bin/su"; fi

    local is_secure=false
    local check_type=""
    local pam_output=""
    local wheel_group_output="" pam_lines pam_line
    local details=""

    local group_query_output="" group_query_status=0 group_lookup_unknown=false group_query_errors=""
    lookup_su_group() {
        group_query_status=0
        group_query_output="$(ciip_getent group "$1")" || group_query_status=$?
        if (( group_query_status != 0 && group_query_status != 2 )); then
            group_query_errors+="${newline}- 그룹 조회($1): 확인 불가 (종료코드 $group_query_status)"
            [[ "${2:-decision}" != decision ]] || group_lookup_unknown=true
        fi
        return "$group_query_status"
    }

    # Separate enforcing rules from comments and permissive control flags.
    if [ -r "$pam_file" ]; then
        pam_output="$(command_exec sed 's/#.*//' "$pam_file" |
            grep -E '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+([^[:space:]]*/)?pam_wheel[.]so([[:space:]]|$)' || true)"
        local rule group
        while IFS= read -r rule; do
            [[ -n "$rule" ]] || continue
            if [[ "$rule" =~ (^|[[:space:]])(trust|deny)($|[[:space:]]) ]]; then
                continue
            fi
            group="wheel"
            if [[ "$rule" =~ (^|[[:space:]])group=([^[:space:]]+) ]]; then
                group="${BASH_REMATCH[2]}"
            fi
            if lookup_su_group "$group" ||
               { [[ ! "$rule" =~ (^|[[:space:]])group= ]] && lookup_su_group 0; }; then
                is_secure=true
                check_type="PAM"
                break
            fi
        done <<< "$pam_output"
    fi

    # 2. File Permission Assessment (Alternative or Secondary)
    local su_stat=$(command_exec ls -l "$su_bin" 2>/dev/null || true)
    local su_perm=$(command_exec stat -Lc "%a" "$su_bin" 2>/dev/null || true)
    local su_owner_group group_unverified=false root_group
    su_owner_group="$(command_exec stat -Lc '%u:%g' "$su_bin" 2>/dev/null)" || su_owner_group=""



    if [[ "$is_secure" == false && "$su_perm" =~ ^[0-7]{3,4}$ ]] &&
        (( (8#$su_perm & 0001) == 0 )); then
        group_unverified=true
        if [[ "$su_owner_group" == 0:* ]] &&
            { (( (8#$su_perm & 0010) == 0 )) ||
              { [[ "$su_owner_group" == 0:0 ]] &&
                lookup_su_group 0 && root_group="$group_query_output" && [[ "$root_group" == *:0: ]] &&
                command_exec awk -F: '$4 == 0 && $3 != 0 { found=1 } END { exit found }' /etc/passwd; }; }; then
            is_secure=true
            check_type="File Permission"
        fi
    fi

    # 3. Wheel Group Check
    if lookup_su_group wheel information; then
        wheel_group_output="- wheel 그룹: ${group_query_output//$newline/, }"
    elif (( group_query_status == 2 )); then
        wheel_group_output="- wheel 그룹: 없음"
    else
        wheel_group_output="- wheel 그룹: 확인 불가 (조회 종료코드 ${group_query_status})"
    fi

    local pam_rc=0
    pam_lines="$(command_exec grep "pam_wheel.so" "$pam_file" 2>/dev/null)" || pam_rc=$?
    if (( pam_rc == 0 )); then
        while IFS= read -r pam_line; do
            command_result+="- ${pam_file}의 pam_wheel.so 행: ${pam_line}${newline}"
        done <<< "$pam_lines"
    elif (( pam_rc == 1 )); then
        command_result="- ${pam_file}: pam_wheel.so 설정 없음${newline}"
    else
        command_result="- ${pam_file}: 확인 불가 (grep 종료코드 $pam_rc)${newline}"
    fi
    command_result+="- ${su_bin}: ${su_stat:-확인 불가}${newline}${wheel_group_output}${group_query_errors}"

    local interactive_accounts external_accounts=""
    interactive_accounts="$(command_exec awk -F: '
        NF != 7 || $1 == "" || $3 !~ /^[0-9]+$/ { invalid=1; next }
        $1 == "root" && $3+0 == 0 { root++; next }
        $7 !~ /(^|\/)(nologin|false|sync|shutdown|halt)$/ { count++ }
        END { if (invalid || root != 1) exit 1; print count+0 }
    ' /etc/passwd 2>/dev/null)" || interactive_accounts=""
    command_result+="${newline}- root 외 로컬 대화형 계정: ${interactive_accounts:-확인 불가}${interactive_accounts:+개}"

    # 최종 판정
    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="su 명령어가 특정 그룹(wheel) 또는 권한 제어를 통해 제한되고 있음 ($check_type)"
    elif [[ ! "$su_perm" =~ ^[0-7]{3,4}$ || ! -r "$pam_file" ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 실행 파일 권한 또는 PAM 구성을 확인할 수 없습니다."
    elif [[ "$group_unverified" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 실행 파일의 소유자와 실행 권한을 가진 그룹의 승인 범위를 확인하세요."
    elif [[ "$interactive_accounts" == 0 && "${CIIP_UNIX_SU_ROOT_ONLY:-}" == 1 ]] &&
        ciip_external_account_source passwd; then
        local external_failed=false
        external_accounts="$(ciip_account_list passwd /etc/passwd "" report_status | awk -F: '
            NF == 7 && $1 != "" && !($1 == "root" && $3+0 == 0) && $7 !~ /(^|\/)(nologin|false|sync|shutdown|halt)$/ { count++ }
            END { print count+0 }
        ')" || external_failed=true
        command_result+="${newline}- 담당자 값 불일치: CIIP_UNIX_SU_ROOT_ONLY=1이지만 외부 계정 저장소 사용 또는 확인 불가"
        if [[ "$external_failed" == true ]]; then
            command_result+="${newline}- getent로 확인한 외부 대화형 계정: 확인 불가 (조회 실패 또는 빈 응답)"
        else
            command_result+="${newline}- getent로 확인한 외부 대화형 계정: ${external_accounts}개"
        fi
        if (( external_accounts > 0 )); then
            diagnosis_result="VULNERABLE"
            status="취약"
            inspection_summary="root 전용 환경으로 지정했지만 외부 계정 저장소에서 일반 사용자 계정이 확인되었고 su 명령어 사용 제한이 없습니다."
        else
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="root 전용 환경으로 지정했지만 외부 계정 저장소의 일반 사용자 유무를 확인할 수 없습니다. 외부 계정을 직접 확인하세요."
        fi
    elif [[ "$interactive_accounts" == 0 && "${CIIP_UNIX_SU_ROOT_ONLY:-}" == 1 ]]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="운영자가 root 전용 환경을 확인했고 로컬 목록에 root 외 대화형 계정이 없습니다."
    elif [[ -z "$interactive_accounts" || "$interactive_accounts" == 0 ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="로컬 및 외부 계정을 검토해 일반 사용자가 없는 root 전용 환경 예외의 적용 여부를 확인하세요."
    elif [[ "$group_lookup_unknown" == true ]]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 제한에 필요한 그룹을 조회하지 못했습니다. PAM 적용 그룹을 직접 확인하세요."
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="su 명령어 사용 제한(PAM pam_wheel.so 또는 파일 권한)이 설정되지 않음"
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
