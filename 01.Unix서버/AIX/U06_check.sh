#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-06
# @Category    : Unix Server
# @Platform    : AIX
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
    local command_executed=""
    local newline=$'\n'

    # 진단 로직 구현
    # AIX: su 명령어의 권한과 그룹 설정 확인 (wheel 그룹, 4750 권한)
    
    local su_bin="/usr/bin/su"
    if [ ! -f "$su_bin" ]; then su_bin="/bin/su"; fi

    local is_secure=false
    local check_type=""
    local wheel_group_output=""
    local su_perm_output=""
    local details=""
    local review_group=""

    # 1. Wheel Group Check
    if command_exec grep -q "^wheel:" /etc/group; then
        local wheel_entry
        if wheel_entry=$(command_exec grep "^wheel:" /etc/group 2>/dev/null) && [[ -n "$wheel_entry" ]]; then
            wheel_group_output="- wheel 그룹: $wheel_entry"
        else
            wheel_group_output="- wheel 그룹: 확인 불가 (/etc/group 재조회 실패)"
        fi
        details="wheel 그룹 존재함"
    else
        if [[ $? == 1 ]]; then
            wheel_group_output="- wheel 그룹: 설정 없음"
        else
            wheel_group_output="- wheel 그룹: 확인 불가 (/etc/group 조회 실패)"
        fi
        details="wheel 그룹 없음"
    fi

    # 2. File Permission Assessment (Primary for AIX/HP-UX/Solaris per guide)
    # Check if others permission is 0 (e.g., -rwsr-x---)
    
    if [ -f "$su_bin" ]; then
        local su_ls="" su_unread=""
        su_ls=$(command_exec ls -ld "$su_bin" 2>/dev/null) || su_unread=1

        # Parse permissions from ls -ld output (e.g. -rwsr-x---)
        local perms=$(echo "$su_ls" | awk '{print $1}')
        # Check last 3 characters (others permissions)
        local others_perm="${perms:7:3}"

        local su_group=$(echo "$su_ls" | awk '{print $4}')
        local mode_format='^.[-rwxsStTlL]{9}'
        # 일부만 출력하고 실패한 조회는 권한 근거로 쓰지 않는다.
        [[ -z "$su_unread" && "$perms" =~ $mode_format && -n "$su_group" ]] || { su_unread=1; su_group=""; others_perm=""; }
        su_perm_output="- $su_bin 권한: ${perms:-확인 불가}${newline}- 소유 그룹: ${su_group:-확인 불가}"
        [[ -z "$su_unread" ]] || su_perm_output="- $su_bin 권한: 확인 불가 (권한 조회 실패)${su_ls:+: $su_ls}"
        if [[ -n "$su_unread" ]]; then
             details="${details}, su 권한 확인 불가"
        elif [[ "$others_perm" != *[xt] && "$su_group" != wheel ]]; then
             review_group="$su_group"
             details="${details}, su 소유 그룹 ${su_group}의 구성원 확인 필요"
        elif [[ "$others_perm" != *[xt] ]]; then
             is_secure=true
             check_type="File Permission"
             details="${details}, su 명령어 실행 권한 제한됨 (Others 실행 권한 없음)"
        else
             is_secure=false
             details="${details}, su 명령어 실행 권한이 일반 사용자에게 허용됨 (Others: ${others_perm})"
        fi
    else
        su_perm_output="- su 실행 파일: 확인 불가"
        details="${details}, su 실행 파일 찾을 수 없음"
    fi

    command_result="${su_perm_output}${newline}${wheel_group_output}"

    # 최종 판정
    if [ "$is_secure" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="su 명령어가 특정 그룹만 사용 가능하도록 제한됨 ($check_type)"
    elif [ -n "$review_group" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 실행이 ${review_group} 그룹에 제한되어 있음. 그룹 구성원이 su 사용 대상자인지 확인 필요"
    elif [ -n "${su_unread:-}" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 실행 파일의 권한을 확인하지 못했습니다. 일반 사용자가 실행할 수 있는지 확인하세요."
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="su 명령어 사용 제한(파일 권한)이 설정되지 않음"
    fi

    # 결과 저장
    if [ ! -f "$su_bin" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="su 실행 파일을 확인하지 못함"
    fi

    # 확장 ACL은 기본 권한 문자만으로 유효 권한을 알 수 없다.
    if [ "$diagnosis_result" = GOOD ]; then
        local acl_listing=""
        if ! acl_listing=$(command_exec LC_ALL=C ls -eld "$su_bin" 2>/dev/null) || [ "${acl_listing:10:1}" = + ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="su 실행 파일의 확장 ACL 표시가 있거나 확인하지 못했습니다. ACL의 실행 권한을 확인하세요."
            command_result+="${newline}- 확장 ACL: 표시 있음 또는 조회 불가"
        else
            command_result+="${newline}- 확장 ACL: 표시 없음"
        fi
    fi

    # 일반 사용자 계정 없이 root만 쓰면 su 제한이 불필요하다.
    if [ "$diagnosis_result" != GOOD ] && [ -f "$su_bin" ]; then
        local root_only=0 low_accounts=""
        low_accounts="$(ciip_root_only_accounts /etc/passwd)" || root_only=$?
        case "$root_only" in
            0)
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="root 외 일반 사용자 계정이 없어 su 명령어 사용 제한이 필요하지 않음"
                command_result+="${newline}- root 외 일반 사용자 계정: 없음"
                ;;
            2)
                diagnosis_result="MANUAL"
                status="수동진단"
                inspection_summary="일반 사용자 계정 유무를 끝까지 확인하지 못함(파일 읽기·형식 오류 또는 외부 계정 저장소). root 외 계정이 있으면 su 사용 제한을 확인하세요."
                command_result+="${newline}- 일반 사용자 계정: 확인 불가"
                [ -z "$low_accounts" ] || command_result+="${newline}- 낮은 UID 서비스 계정: ${low_accounts}"
                ;;
            3)
                command_result+="${newline}- 낮은 UID 서비스 계정: ${low_accounts}"
                # su 소유 그룹·ACL 확인 사유가 이미 있으면 그 요약을 유지한다.
                if [ "$diagnosis_result" = VULNERABLE ]; then
                    diagnosis_result="MANUAL"
                    status="수동진단"
                    inspection_summary="su 명령어 사용 제한(파일 권한)이 설정되지 않았으나 root 외 로그인 계정이 낮은 UID 서비스 계정뿐임: ${low_accounts}. 일반 사용자가 쓰는 계정인지 확인 필요"
                fi
                ;;
        esac
    fi

    # 실행 비트만으로는 전환 대상별 그룹 제한을 확인할 수 없다.
    if [[ ( "$diagnosis_result" == VULNERABLE || "${root_only:-}" == 3 ) && "${others_perm:-}" == *[xt] ]]; then
        local user_file=/etc/security/user policy section groups review=""
        if [[ ! -f "$user_file" || ! -r "$user_file" ]] ||
           ! policy=$(command_exec awk '
                /^[[:space:]]*[*#]/ { next }
                /^[[:space:]]*[^[:space:]:=]+:/ {
                    section=$1
                    sub(/:.*/, "", section)
                    next
                }
                (section == "root" || section == "default") && /^[[:space:]]*sugroups[[:space:]]*=/ {
                    sub(/^[^=]*=[[:space:]]*/, "")
                    sub(/[[:space:]]*#.*/, "")
                    sub(/[[:space:]]+$/, "")
                    values[section]=$0
                }
                END {
                    if ("root" in values) print "root:" values["root"]
                    else if ("default" in values) print "default:" values["default"]
                }
            ' "$user_file" 2>/dev/null); then
            review="root에 적용되는 sugroups와 그룹 구성원을 확인하세요."
            command_result+="${newline}- $user_file: sugroups 확인 불가 (파일 없음 또는 읽기 실패)"
        elif [[ -n "$policy" ]]; then
            section=${policy%%:*}
            groups=${policy#*:}
            command_result+="${newline}- $user_file $section 구획: sugroups=${groups:-빈 값}"
            # ALL 또는 제외 목록만으로는 특정 그룹에 한정되지 않는다.
            if [[ ! "$groups" =~ (^|,)[[:space:]]*ALL[[:space:]]*(,|$) &&
                  "$groups" =~ (^|,)[[:space:]]*[^![:space:],] ]]; then
                review="root 전환에 그룹 제한이 있습니다. 다른 대상 계정의 개별 설정과 그룹 구성원을 확인하세요."
            fi
        elif [[ "$root_only" == 3 ]]; then
            command_result+="$newline- $user_file root·default 구획: sugroups 설정 없음"
        fi
        if [[ -n "$review" ]]; then
            if [[ "$diagnosis_result" == MANUAL ]]; then
                command_result+="$newline- $review"
            else
                diagnosis_result="MANUAL"
                status="수동진단"
                inspection_summary="$review"
            fi
        fi
    fi

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_su /etc/security/user /etc/group "${review_group:-}"
    fi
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
