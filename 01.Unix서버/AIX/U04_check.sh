#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : U-04
# @Category    : Unix Server
# @Platform    : AIX
# @Severity    : 상
# @Title       : 비밀번호 파일 보호
# @Description : /etc/passwd 비밀번호 필드가 '!'인지 확인 및 /etc/security/passwd 사용 여부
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

# 가이드라인 정보 (Spaces added for readability)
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
    # AIX: /etc/passwd second field should be '!'
    # Encrypted passwords stored in /etc/security/passwd
    
    local shadow_file="/etc/security/passwd"
    local unknown_users=""
    local passwd_file="/etc/passwd"
    local shadow_exists=false
    local all_users_shadow=true
    local non_shadow_users=""
    local total_users=0

    # 1) /etc/security/passwd 파일 존재 확인
    if [ -f "$shadow_file" ]; then
        shadow_exists=true
    fi

    # 2) /etc/passwd 파일의 각 사용자 비밀번호 필드(두 번째 필드) 확인
    [ ! -r "$passwd_file" ] || command_read "$passwd_file"
    [ ! -r "$passwd_file" ] || while IFS=: read -r username password uid uid_number gid gecos home shell || [[ -n "$username$password" ]]; do
        ((total_users++)) || true
        
        # 비밀번호 필드가 '!'가 아닌 경우 확인
        case "$username" in ''|\#*|+*|-*) continue ;; esac
        if [ "$password" != "!" ] && [ "$password" != "*" ]; then
            case "$password" in
                '$'[0-9a-z]*'$'*|'{'*'}'?*) ;;  # 암호화된 해시
                ''|x|'!'*) all_users_shadow=false; non_shadow_users="${non_shadow_users}${username}, " ;;
                *) unknown_users="${unknown_users}${username}, " ;;
            esac
        fi
    done < "$passwd_file"

    # --- 명령어 실행 및 원본 출력 캡처 ---
    # 실제 ls -l 명령 실행 결과 캡처
    if [[ -r "$passwd_file" ]]; then
        command_result="- $passwd_file: ${total_users}줄 확인"
    else
        command_result="- $passwd_file: 읽기 불가"
        command_none "계정 파일을 읽을 수 없고 보호 저장소 파일도 확인되지 않음"
    fi
    if [ -f "$shadow_file" ]; then
        if command_exec ls -l "$shadow_file" >/dev/null 2>&1; then
            command_result+="${newline}- $shadow_file: 파일 있음"
        else
            command_result+="${newline}- $shadow_file: 파일 있음, 상세 정보 확인 불가 (ls 조회 실패)"
        fi
    else
        command_result+="${newline}- $shadow_file: 파일 없음 또는 접근 불가"
    fi

    if [ -n "$non_shadow_users" ]; then
        command_result+="${newline}- 보호 표식 확인 필요 계정: ${non_shadow_users%, }"
    fi

    # 크로스 플랫폼 참고
    # ※ AIX: /etc/security/passwd

    # 최종 판정
    if [ "$shadow_exists" = true ] && [ "$all_users_shadow" = true ]; then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="쉐도우 패스워드 사용 및 /etc/passwd 파일 보호 양호"
    else
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="쉐도우 패스워드 미사용 또는 /etc/passwd 파일에 평문 암호 존재"
    fi

    # 결과 저장 (통합형 인자 사용)
    # 암호화 저장은 그 자체로 양호 조건이다. 해시 형식을 알 수 없거나 조회하지 못하면 확정하지 않는다.
    if [ "${all_users_shadow:-${passwd_protected:-true}}" = true ] && [ -r "$passwd_file" ]; then
        if [ -n "$unknown_users" ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/passwd 비밀번호 필드의 암호화 여부를 구분할 수 없는 계정: ${unknown_users%, }"
        elif [ "$diagnosis_result" = VULNERABLE ] && command_exec grep '^[^:]*:[${]' "$passwd_file" >/dev/null 2>&1 && ! command_exec grep '^[^:]*:[x!]:' "$passwd_file" >/dev/null 2>&1; then
            diagnosis_result="GOOD"
            status="양호"
            inspection_summary="/etc/passwd의 비밀번호가 암호화되어 저장됨"
        fi
    fi
    if [ ! -r "$passwd_file" ] || { [ -d /etc/security ] && [ ! -x /etc/security ]; }; then
        if [ "${all_users_shadow:-${passwd_protected:-true}}" = true ] || [ ! -r "$passwd_file" ]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="계정 파일 또는 비밀번호 저장소에 접근할 수 없어 확인하지 못함"
        fi
    fi

    # /etc/security/passwd의 저장 값(빈 값·평문) 확인
    if [ "$diagnosis_result" = GOOD ] && [ -e "$shadow_file" ]; then
        local stored=""
        if [ ! -r "$shadow_file" ] || ! stored=$(command_exec awk '
            /^[[:space:]]*([*#]|$)/ { next }
            /^[^[:space:]=:]+:/ { user=$1; sub(/:.*/, "", user); next }
            /^[[:space:]]*password([[:space:]=]|$)/ {
                value=$0
                valid=sub(/^[[:space:]]*password[[:space:]]*=[[:space:]]*/, "", value)
                sub(/[[:space:]]+$/, "", value)
                if (user == "") odd = odd "(구획 미확인) "
                else if (!valid || value ~ /[[:space:]]/) odd = odd user " "
                else if (value == "") empty = empty user " "
                else if (value !~ /^([*!]|[{][A-Za-z0-9]+[}].|[$][0-9a-z]+[$])/ && !(length(value) == 13 && value ~ /^[.\/0-9A-Za-z]+$/)) odd = odd user " "
            }
            END { printf "%s|%s", empty, odd }
        ' "$shadow_file" 2>/dev/null); then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="/etc/security/passwd를 읽을 수 없어 저장된 비밀번호의 암호화를 확인하지 못함"
        else
            if [ -n "${stored%%|*}" ]; then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="/etc/security/passwd에 비밀번호 값이 비어 있는 계정: ${stored%%|*}"
                command_result+="${newline}- 빈 password 속성: ${stored%%|*}"
            fi
            if [ -n "${stored#*|}" ]; then
                command_result+="${newline}- password 속성 확인 필요: ${stored#*|}"
                if [ "$diagnosis_result" = GOOD ]; then
                    diagnosis_result="MANUAL"
                    status="수동진단"
                    inspection_summary="/etc/security/passwd의 저장 값이 암호화 해시 형식이 아닌 계정: ${stored#*|}"
                fi
            fi
        fi
    fi

    # !는 보호 저장소 참조 표식이다. 동일 이름이 없으면 다른 인증명/외부 인증일 수도
    # 있으므로 평문 또는 로그인 허용으로 단정하지 않고 수집 범위를 남긴다.
    if [[ "$diagnosis_result" == GOOD && -e "$shadow_file" ]]; then
        local storage_scope="" protected_count=0 unresolved_count=0
        if [[ -r "$passwd_file" && -r "$shadow_file" ]] &&
           storage_scope=$(command_exec LC_ALL=C awk '
               FILENAME == ARGV[1] {
                   count=split($0, fields, ":")
                   if (count == 7 && fields[1] !~ /^[#+-]/ && fields[1] != "" && fields[2] == "!")
                       required["account:" fields[1]]=1
                   next
               }
               /^[[:space:]]*([#*]|$)/ { next }
               {
                   line=$0
                   sub(/^[[:space:]]*/, "", line)
                   sub(/[[:space:]]*$/, "", line)
                   if (line ~ /^[^[:space:]:]+:$/) {
                       sub(/:$/, "", line)
                       stanzas["account:" line]=1
                   }
               }
               END {
                   for (name in required) {
                       total++
                       if (!(name in stanzas)) {
                           missing++
                           names=names (missing > 1 ? ", " : "") substr(name, 9)
                       }
                   }
                   printf "%d:%d:%s", total, missing, names
               }
           ' "$passwd_file" "$shadow_file" 2>/dev/null) &&
           [[ "$storage_scope" =~ ^([0-9]+):([0-9]+):(.*)$ ]]; then
            protected_count="${BASH_REMATCH[1]}" unresolved_count="${BASH_REMATCH[2]}"
            command_result+="${newline}- 보호 표식(!) 계정: ${protected_count}개${newline}- 같은 이름의 저장소 구획 미확인: ${unresolved_count}개"
            if (( unresolved_count > 0 )); then
                command_result+=" (${BASH_REMATCH[3]})"
                diagnosis_result="MANUAL"
                status="수동진단"
                inspection_summary="일부 보호 표식 계정의 저장소 범위를 확인하지 못했습니다. 다른 인증명 매핑·외부 인증 여부와 실제 보호 저장값을 확인하세요."
            fi
        elif [[ -e "$shadow_file" ]]; then
            diagnosis_result="MANUAL"
            status="수동진단"
            inspection_summary="계정 보호 표식과 비밀번호 저장소의 대응 범위를 조회하지 못했습니다."
            command_result+="${newline}- 계정·저장소 대응 범위: 조회 실패"
        fi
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
