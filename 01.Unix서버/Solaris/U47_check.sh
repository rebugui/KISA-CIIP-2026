#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : U-47
# @Category    : Unix Server
# @Platform    : Solaris (Oracle)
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
source "${SCRIPT_DIR}/lib/unix_evidence.sh"
source "${SCRIPT_DIR}/lib/postfix_relay.sh" || exit 1

audit_unix_mail_relay() {
    local etc="$1" setting result deny early file maps rules exim_command
    local counts='^([0-9]+):([0-9]+)$'
    diagnosis_result="MANUAL"
    status="수동진단"
    inspection_summary="실제 SMTP 서비스별 승인 네트워크·인증·수신자 정책과 릴레이 제한을 대조하세요."
    command_none "메일 정책 조회 명령과 읽을 수 있는 Sendmail 설정 파일 없음"
    command_result=""

    if command -v postconf >/dev/null 2>&1; then
        for setting in smtpd_relay_restrictions smtpd_recipient_restrictions; do
            if result=$(command_exec LC_ALL=C postconf -h "$setting" 2>/dev/null | awk '
                { gsub(/,/, " ") }
                {
                    for (i=1; i<=NF; i++) {
                        if ($i ~ /^(reject|defer)_unauth_destination$/) deny++
                        if ($i == "permit" && !deny) early++
                    }
                }
                END { printf "%d:%d", deny, early }
            ') && [[ "$result" =~ $counts ]]; then
                deny="${BASH_REMATCH[1]}"
                early="${BASH_REMATCH[2]}"
                command_result+="- Postfix ${setting} 비인가 목적지 제한: ${deny}건"$'\n'
                command_result+="- 제한 앞 무조건 허용: ${early}건"$'\n'
            else
                command_result+="- Postfix ${setting}: 조회 불가"$'\n'
            fi
        done
        if result=$(command_postconf_overrides relay 2>/dev/null | awk '
            /^[^[:space:]\/=]+\/[^[:space:]\/=]+\/(smtpd_relay_restrictions|smtpd_recipient_restrictions|mynetworks|relay_domains)[[:space:]]*=/ { count++ }
            END { print count+0 }
        '); then
            command_result+="- Postfix 서비스별 릴레이 관련 재정의: ${result}건"$'\n'
        else
            command_result+="- Postfix 서비스별 재정의: 조회 불가"$'\n'
        fi
    else
        command_result+="- postconf: 명령 없음"$'\n'
    fi

    if exim_command=$(command -v exim4 || command -v exim); then
        result=$(read_unix_exim_acl "$exim_command" acl_smtp_rcpt)
        command_result+="- Exim SMTP 수신자 ACL: ${result}"$'\n'
    else
        command_result+="- exim4·exim: 명령 없음"$'\n'
    fi

    for file in "$etc/mail/sendmail.cf" "$etc/sendmail.cf"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if [[ -f "$file" ]] && result=$(command_exec LC_ALL=C awk '
            /^Kaccess[[:space:]]/ { maps++ }
            /^Scheck_rcpt([[:space:]]|$)/ { rules++ }
            END { printf "%d:%d", maps, rules }
        ' "$file" 2>/dev/null) && [[ "$result" =~ $counts ]]; then
            maps="${BASH_REMATCH[1]}"
            rules="${BASH_REMATCH[2]}"
            command_result+="- $file 접근 맵 선언(Kaccess): ${maps}건"$'\n'
            command_result+="- $file 규칙 집합(Scheck_rcpt): ${rules}건"$'\n'
        else
            command_result+="- $file: 조회 불가"$'\n'
        fi
    done

    command_result="${command_result%$'\n'}"
}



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


    local status inspection_summary command_result command_executed
    audit_unix_mail_relay /etc
    local service_state="" service_evidence="" service_query="" mail_products="" mail_config=""
    read_unix_service_state Solaris smtp /etc
    read_unix_mail_product /etc
    if [[ "$service_state" == running && "$mail_products" == Postfix && "$mail_config" == standard ]]; then
        judge_postfix_relay
    fi
    apply_unix_service_state SMTP

    if [[ -n "${SCRIPT_DIR:-}" ]] && source "$SCRIPT_DIR/lib/commercial_reference.sh"; then
        unix_ref_relay /etc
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
