#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-47
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 스팸메일 릴레이 제한
# @Description : 메일 릴레이 제한 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "${SCRIPT_DIR}/lib/results.sh"
command_log_start
source "$SCRIPT_DIR/lib/linux_service_state.sh" || exit 1
source "${SCRIPT_DIR}/lib/linux_mail_policy.sh" || exit 1
source "${SCRIPT_DIR}/lib/postfix_relay.sh" || exit 1

ITEM_ID="U-47"
ITEM_NAME="스팸메일 릴레이 제한"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="스팸메일 서버로의 악용 방지 및 서버 과부하를 방지하기 위함"
GUIDELINE_THREAT="SMTP 서버의 릴레이 기능을 제한하지 않을 경우, 악의적인 사용 목적을 가진 사용자들이 스팸 메일 서버로 사용하거나 DoS 공격의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="릴레이 제한이 설정된 경우"
GUIDELINE_CRITERIA_BAD="릴레이 제한이 설정되어 있지 않은 경우"
GUIDELINE_REMEDIATION="메일 서비스를 사용하지 않는 경우 서비스 중지 및 비활성화 설정 메일 서비스 사용 시 릴레이 방지 설정 또는 릴레이 대상 접근 제어 설정"

# ============================================================================
# 진단 함수
# ============================================================================

# 진단 수행
diagnose() {


    diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="실제 SMTP 데몬에서 허용된 발신 네트워크·인증·수신자 정책과 릴레이 거부 동작을 확인하세요."
    local command_result=""
    local settings setting count file
    command_none "postconf·exim 명령과 sendmail.cf가 모두 없음"
    if command -v postconf >/dev/null 2>&1; then
        if settings="$(command_exec postconf -h smtpd_relay_restrictions smtpd_recipient_restrictions 2>/dev/null)"; then
            count="$(awk '{ gsub(/,/, " "); for(i=1;i<=NF;i++) if ($i ~ /^(reject|defer)_unauth_destination$/) n++ } END {print n+0}' <<< "$settings")"
            command_result+="- Postfix 비인가 목적지 제한 지시자: ${count}개"$'\n'
        else
            command_result+="- Postfix 릴레이 설정: 확인 불가 (postconf 조회 실패)"$'\n'
        fi
    fi
    local exim_command
    if exim_command="$(command -v exim4 || command -v exim)"; then
        if setting="$(command_exec "$exim_command" -bP acl_smtp_rcpt 2>/dev/null)" &&
           [[ "$setting" =~ ^acl_smtp_rcpt[[:space:]]*=[[:space:]]*([^[:space:]].*)?$ ]]; then
            if [[ -n "${BASH_REMATCH[1]}" ]]; then
                command_result+="- Exim 수신자 ACL(acl_smtp_rcpt): 설정됨"$'\n'
            else
                command_result+="- Exim 수신자 ACL(acl_smtp_rcpt): 설정 없음"$'\n'
            fi
        else
            command_result+="- Exim 수신자 ACL(acl_smtp_rcpt): 확인 불가 (exim 조회 실패)"$'\n'
        fi
    fi
    for file in /etc/mail/sendmail.cf /etc/sendmail.cf; do
        [[ -f "$file" ]] || continue
        if count="$(command_exec awk '/^[[:space:]]*Kaccess[[:space:]]/ {n++} END {print n+0}' "$file" 2>/dev/null)"; then
            command_result+="- ${file} 접근 맵 선언: ${count}개"$'\n'
        else
            command_result+="- ${file}: 확인 불가 (조회 실패)"$'\n'
        fi
    done
    linux_relay_lines
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-- 메일 서버 릴레이 설정: 기본 경로에서 찾지 못함}"

    local service_state service_evidence
    read_linux_service_state smtp
    if [[ "$service_state" == stopped ]]; then
        apply_linux_service_state SMTP
    else
        command_result+=$'\n'"$service_evidence"
        if [[ "$service_state" == running && "$(linux_mail_product)" == Postfix ]]; then
            judge_postfix_relay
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
    # 진단 시작 표시
    show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"

    # 디스크 공간 확인
    check_disk_space

    # 진단 수행
    diagnose

    # 진단 완료 표시
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result:-UNKNOWN}"

    return 0
}

# 스크립트 직접 실행 시에만 진단 수행
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
