#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-48
# @Category    : UNIX > 3. 서비스 관리
# @Platform    : Solaris
# @Severity    : 중
# @Title       : expn, vrfy 명령어 제한
# @Description : SMTP 서버의 EXPN 및 VRFY 명령어 비활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "${SCRIPT_DIR}/lib/unix_evidence.sh"

audit_unix_smtp_commands() {
    local etc="$1" result option file exim_command
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 SMTP 서비스별 EXPN·VRFY 제한과 적용 범위를 확인하세요."
    command_none "SMTP 설정 조회 명령과 읽을 수 있는 Sendmail 설정 파일 없음"
    command_result=""

    if command -v postconf >/dev/null 2>&1; then
        if result=$(command_exec LC_ALL=C postconf -h disable_vrfy_command 2>/dev/null) &&
           [[ "$result" == yes || "$result" == no ]]; then
            command_result+="- Postfix disable_vrfy_command: ${result}"$'\n'
        else
            command_result+="- Postfix VRFY 기본 설정: 조회 불가"$'\n'
        fi
        if result=$(command_postconf_overrides vrfy 2>/dev/null | awk '
            /^[^[:space:]\/=]+\/[^[:space:]\/=]+\/disable_vrfy_command[[:space:]]*=/ {
                count++
                sub(/^[^=]+=[[:space:]]*/, "")
                sub(/[[:space:]]+$/, "")
                if ($0 == "yes") disabled++
                else if ($0 == "no") enabled++
            }
            END { printf "%d건, 비활성 %d건, 활성 %d건", count, disabled, enabled }
        '); then
            command_result+="- Postfix 서비스별 VRFY 재정의: ${result}"$'\n'
        else
            command_result+="- Postfix 서비스별 VRFY 재정의: 조회 불가"$'\n'
        fi
    else
        command_result+="- postconf: 명령 없음"$'\n'
    fi

    if exim_command=$(command -v exim4 || command -v exim); then
        for option in acl_smtp_expn acl_smtp_vrfy; do
            result=$(read_unix_exim_acl "$exim_command" "$option")
            command_result+="- Exim ${option}: ${result}"$'\n'
        done
    else
        command_result+="- exim4·exim: 명령 없음"$'\n'
    fi

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(read_sendmail_privacy_policy "$file" smtp) && [[ "$result" != unknown ]]; then
            command_result+="- $file PrivacyOptions: ${result}"$'\n'
        else
            command_result+="- $file PrivacyOptions: 해석 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
}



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
    local status inspection_summary command_result command_executed
    audit_unix_smtp_commands /etc
    local service_state="" service_evidence="" service_query="" mail_products="" mail_config=""
    read_unix_service_state Solaris smtp /etc
    read_unix_mail_product /etc
    judge_unix_smtp_commands /etc
    apply_unix_service_state SMTP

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
