#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-48
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : Debian
# @Severity    : 중
# @Title       : expn, vrfy 명령어 제한
# @Description : SMTP 서버의 EXPN 및 VRFY 명령어 비활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_mail_policy.sh" || exit 1

ITEM_ID="U-48"
ITEM_NAME="expn, vrfy 명령어 제한"
SEVERITY="중"

# 가이드라인 정보
GUIDELINE_PURPOSE="SMTP 서비스의 expn,vrfy 명령을 통한 정보 유출을 방지하기 위함"
GUIDELINE_THREAT="expn, vrfy 명령어를 통하여 특정 사용자 계정의 존재 여부를 알 수 있고, 사용자의 정보를 외부로 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="noexpn, novrfy 옵션이 설정된 경우"
GUIDELINE_CRITERIA_BAD="noexpn, novrfy 옵션이 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 메일 서비스 설정 파일에 noexpn,novrfy 또는 goaway 옵션 추가 설정"

diagnose() {
    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실행 중인 SMTP 데몬에서 EXPN과 VRFY가 제한되는지 확인하세요."
    local command_result=""
    local setting option file
    command_none "postconf·exim 명령과 sendmail.cf가 모두 없음"
    if command -v postconf >/dev/null 2>&1; then
        if setting="$(command_exec postconf -h disable_vrfy_command 2>/dev/null)" &&
           [[ "$setting" == yes || "$setting" == no ]]; then
            command_result+="- Postfix disable_vrfy_command: ${setting}"$'\n'
        else
            command_result+="- Postfix disable_vrfy_command: 확인 불가 (postconf 조회 실패)"$'\n'
        fi
    fi
    local exim_command
    if exim_command="$(command -v exim4 || command -v exim)"; then
        for option in acl_smtp_expn acl_smtp_vrfy; do
            if setting="$(command_exec "$exim_command" -bP "$option" 2>/dev/null)" &&
               [[ "$setting" =~ ^${option}[[:space:]]*=[[:space:]]*([^[:space:]].*)?$ ]]; then
                if [[ -n "${BASH_REMATCH[1]}" ]]; then
                    command_result+="- Exim ${option}: 설정됨"$'\n'
                else
                    command_result+="- Exim ${option}: 설정 없음"$'\n'
                fi
            else
                command_result+="- Exim ${option}: 확인 불가 (exim 조회 실패)"$'\n'
            fi
        done
    fi
    for file in /etc/mail/sendmail.cf /etc/sendmail.cf; do
        [[ -f "$file" ]] || continue
        if setting="$(command_exec awk '
            /^[[:space:]]*O[[:space:]]+PrivacyOptions[[:space:]]*=/ {
                sub(/^[^=]*=/, "")
                noexpn=($0 ~ /(^|[[:space:],])(noexpn|goaway)([[:space:],]|$)/)
                novrfy=($0 ~ /(^|[[:space:],])(novrfy|goaway)([[:space:],]|$)/)
            }
            END { printf "EXPN 제한 %s, VRFY 제한 %s", (noexpn ? "설정됨" : "설정 없음"), (novrfy ? "설정됨" : "설정 없음") }
        ' "$file" 2>/dev/null)"; then
            command_result+="- ${file} PrivacyOptions: ${setting}"$'\n'
        else
            command_result+="- ${file} PrivacyOptions: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- SMTP 명령 제한 설정: 기본 경로에서 찾지 못함}"

    local service_state service_evidence
    read_linux_service_state smtp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state SMTP
    else
        command_result+=$'\n'"$service_evidence"
        [[ "$service_state" != running ]] || judge_smtp_commands
    fi

    save_dual_result \
        "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" \
        "${inspection_summary}" "${command_result}" "" \
        "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" \
        "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"

    verify_result_saved "${ITEM_ID}"
    return 0
}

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
