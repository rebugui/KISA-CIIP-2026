#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : U-47
# @Category    : Unix Server
# @Platform    : Debian
# @Severity    : 상
# @Title       : 스팸 메일 릴레이 제한
# @Description : 메일 릴레이 제한 설정 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==============================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/command_validator.sh"
source "${LIB_DIR}/timeout_handler.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/output_mode.sh"
source "${LIB_DIR}/metadata_parser.sh"


ITEM_ID="U-47"
ITEM_NAME="스팸 메일 릴레이 제한"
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
    local command_result="" command_executed="Postfix 릴레이 제한, Exim 수신자 ACL과 Sendmail 접근 맵 참조 조회"
    local settings setting count file
    if command -v postconf >/dev/null 2>&1; then
        if settings="$(postconf -h smtpd_relay_restrictions smtpd_recipient_restrictions 2>/dev/null)"; then
            count="$(awk '{ gsub(/,/, " "); for(i=1;i<=NF;i++) if ($i ~ /^(reject|defer)_unauth_destination$/) n++ } END {print n+0}' <<< "$settings")"
            command_result+="Postfix 비인가 목적지 제한 지시자 ${count}개"$'\n'
        else
            command_result+="Postfix 릴레이 설정 조회 불가"$'\n'
        fi
    fi
    local exim_command
    if exim_command="$(command -v exim4 || command -v exim)"; then
        if setting="$(timeout 5 "$exim_command" -bP acl_smtp_rcpt 2>/dev/null)" &&
           [[ "$setting" =~ ^acl_smtp_rcpt[[:space:]]*=[[:space:]]*([^[:space:]].*)?$ ]]; then
            if [[ -n "${BASH_REMATCH[1]}" ]]; then
                command_result+="Exim SMTP 수신자 ACL 설정됨"$'\n'
            else
                command_result+="Exim SMTP 수신자 ACL 미설정"$'\n'
            fi
        else
            command_result+="Exim SMTP 수신자 ACL 조회 불가"$'\n'
        fi
    fi
    for file in /etc/mail/sendmail.cf /etc/sendmail.cf; do
        [[ -f "$file" ]] || continue
        if count="$(awk '/^[[:space:]]*Kaccess[[:space:]]/ {n++} END {print n+0}' "$file" 2>/dev/null)"; then
            command_result+="Sendmail 접근 맵 선언 ${count}개"$'\n'
        fi
    done
    command_result="${command_result%$'\n'}"
    command_result="${command_result:-기본 경로에서 메일 서버의 릴레이 설정을 조회하지 못했습니다.}"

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
