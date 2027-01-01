#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-04
# @Category    : Unix Server
# @Platform    : HP-UX
# @Severity    : 상
# @Title       : 비밀번호 파일 보호
# @Description : /etc/passwd 비밀번호 필드 보호 확인 (Trusted Mode 또는 Shadow)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start

ITEM_ID="U-04"
ITEM_NAME="비밀번호 파일 보호"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="일부 오래된 시스템의 경우 /etc/passwd 파일에 비밀번호가 평문으로 저장되므로 사용자 계정 비밀번호가 암호화되어 저장되어 있는지 점검하여 비인가자의 비밀번호 파일 접근 시에도 사용자 계정 비밀번호가 안전하게 관리되고 있는지 확인하기 위함"
GUIDELINE_THREAT="사용자 계정 비밀번호가 저장된 파일이 유출 또는 탈취 시 평문으로 저장된 비밀번호 정보가 노출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="쉐도우 비밀번호를 사용하거나, 비밀번호를 암호화하여 저장하는 경우"
GUIDELINE_CRITERIA_BAD="쉐도우 비밀번호를 사용하지 않고, 비밀번호를 암호화하여 저장하지 않는 경우"
GUIDELINE_REMEDIATION="비밀번호 암호화 저장·관리 설정"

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
    # HP-UX: Trusted Mode (/tcb/files/auth exists) OR Standard Mode with /etc/shadow
    
    local is_trusted=false
    local shadow_exists=false
    local passwd_protected=true
    local non_protected_users=""
    
    # 1) Check Trusted Mode
    if [ -d "/tcb/files/auth" ]; then
        is_trusted=true
    fi
    
    # 2) Check Shadow File
    if [ -f "/etc/shadow" ]; then
        shadow_exists=true
    fi

    # 3) Check /etc/passwd fields
    local unknown_users="" encrypted_seen=false
    # 표준 모드의 13자 crypt 해시. 뒤에 쉼표와 비밀번호 사용 기간 값이 붙을 수 있다.
    local crypt_pattern='^[./0-9A-Za-z]{13}(,[./0-9A-Za-z]{1,4})?$'
    local passwd_file="/etc/passwd"
    local passwd_readable=true
    [ -r "$passwd_file" ] || passwd_readable=false
    [ "$passwd_readable" = false ] || command_read "$passwd_file"
    [ "$passwd_readable" = false ] || while IFS=: read -r username password uid uid_number gid gecos home shell || [[ -n "$username$password" ]]; do
        # In Trusted Mode, password is '*'
        # In Shadow Mode, password is 'x' (usually)
        case "$username" in ''|\#*|+*|-*) continue ;; esac
        if [ "$password" != "*" ] && [ "$password" != "x" ]; then
            case "$password" in
                '$'[0-9a-z]*'$'*|'{'*'}'?*) encrypted_seen=true ;;  # 암호화된 해시
                ''|x|'!'*) passwd_protected=false; non_protected_users="${non_protected_users}${username}, " ;;
                *)
                    if [[ "$password" =~ $crypt_pattern ]]; then
                        encrypted_seen=true
                    else
                        unknown_users="${unknown_users}${username}, "
                    fi
                    ;;
            esac
        fi
    done < "$passwd_file"

    if [ "$is_trusted" = true ]; then
        command_result="- Trusted Mode: /tcb/files/auth 디렉터리 있음"
    elif [ "$shadow_exists" = true ]; then
        local shadow_info
        if ! shadow_info=$(command_exec ls -l /etc/shadow 2>/dev/null); then
            shadow_info="확인 불가 (ls 조회 실패)"
        elif [[ -z "$shadow_info" ]]; then
            shadow_info="확인 불가 (ls 출력 없음)"
        fi
        command_result="- /etc/shadow: $shadow_info"
    else
        command_result="- 비밀번호 저장소: /tcb/files/auth 및 /etc/shadow 없음"
    fi
    if [ "$passwd_readable" = false ]; then
        command_result+="${newline}- /etc/passwd: 확인 불가 (읽기 권한 없음)"
        command_none "/etc/passwd 읽기 권한 없음"
    else
        command_result+="${newline}- /etc/passwd 보호되지 않은 계정: ${non_protected_users%, }"
        [[ -n "$non_protected_users" ]] || command_result+="없음"
        [[ -z "$unknown_users" ]] || command_result+="${newline}- 암호화 여부 확인 불가: ${unknown_users%, }"
    fi

    # 최종 판정
    if ([ "$is_trusted" = true ] || [ "$shadow_exists" = true ]) && [ "$passwd_protected" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="쉐도우 비밀번호(또는 Trusted Mode)를 사용하고 있으며, /etc/passwd 보호됨"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="쉐도우 비밀번호/Trusted Mode 미사용 또는 /etc/passwd 평문 노출"
    fi

    # 결과 저장 (통합형 인자 사용)
    if [ "$passwd_readable" = false ] && [ "$diagnosis_result" = "GOOD" ]; then
        diagnosis_result="MANUAL"
        status="수동진단"
        inspection_summary="/etc/passwd 파일을 읽을 수 없어 확인하지 못함"
    fi

    # 암호화 저장은 그 자체로 양호 조건이다. 해시 형식을 알 수 없거나 조회하지 못하면 확정하지 않는다.
    if [ "${all_users_shadow:-${passwd_protected:-true}}" = true ] && [ -r "$passwd_file" ]; then
        if [ -n "$unknown_users" ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/passwd 비밀번호 필드의 암호화 여부를 구분할 수 없는 계정: ${unknown_users%, }"
        elif [ "$diagnosis_result" = VULNERABLE ] && [ "$encrypted_seen" = true ] && ! command_exec grep '^[^:]*:x:' "$passwd_file" >/dev/null 2>&1; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/passwd의 비밀번호가 암호화되어 저장됨"
        fi
    fi
    if [ ! -r "$passwd_file" ]; then
        if [ "${all_users_shadow:-${passwd_protected:-true}}" = true ] || [ ! -r "$passwd_file" ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="계정 파일 또는 비밀번호 저장소에 접근할 수 없어 확인하지 못함"
        fi
    fi

    source "$SCRIPT_DIR/lib/shadow_empty.sh"
    check_empty_shadow "$passwd_file" /etc/shadow "$is_trusted"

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

    # 결과 저장 확인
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
