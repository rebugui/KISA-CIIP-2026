#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-21
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : HTTP 리디렉션
# @Description : HTTP에서 HTTPS로의 리디렉션 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

diagnose_http_redirect() {
    local host="${CIIP_HTTP_HOST:-}" port="${CIIP_HTTP_PORT:-80}"
    local path="${CIIP_HTTP_PATH:-/}" expected_host="${CIIP_HTTPS_HOST:-?$host}"
    local expected_port="${CIIP_HTTPS_PORT:-?443}" loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
    local result="MANUAL" response_code scan evidence="- HTTP 접속 대상: 미지정 또는 입력 형식 오류"
    local summary="대상 가상 호스트와 루프백 리스너의 주소 및 포트를 확인하세요."

    apache_collect redirect
    if [[ -n "$host" ]] &&
        scan="$(web_redirect "$host" "$port" \
            "$path" "$expected_host" "$expected_port" "$loopback" 2>/dev/null)"; then
        read -r result response_code <<< "$scan"
        if [[ "$response_code" != 0 ]]; then
            evidence="- HTTP 응답 코드: ${response_code}
- 확인 범위: 지정한 호스트의 한 경로 (다른 경로 및 가상 호스트 미확인)"
        elif ! command -v curl >/dev/null; then
            evidence="- curl: 명령 없음"
        else
            evidence="- HTTP 응답 코드: 확인 불가 (유효한 응답 미확인)"
        fi
        case "$result" in
            GOOD)
                summary="선택한 HTTP 경로에서 지정된 HTTPS 출처로 리디렉션합니다."
                ;;
            VULNERABLE)
                summary="선택한 HTTP 경로가 지정된 HTTPS 출처로 리디렉션하지 않습니다."
                ;;
            MANUAL)
                summary="HTTP 응답과 Location 헤더를 확인하세요. 자동 조회에는 curl과 지정한 루프백 리스너가 필요합니다."
                ;;
        esac
    fi

    evidence="$ap_details"$'\n'"$evidence"
    if [[ -z "$host" ]]; then
        result="$ap_result"
        case "$result" in
            GOOD) summary="모든 HTTP 호스트가 모든 요청을 HTTPS로 전환합니다." ;;
            VULNERABLE) summary="HTTPS로 전환하는 설정이 없는 HTTP 호스트가 있습니다." ;;
            *) summary="표시된 전환 조건과 경로, 앞단 장비의 HTTPS 처리 여부를 확인하세요."
               (( ap_complete )) || summary="Apache 설정의 일부 또는 전체를 자동 수집하지 못했습니다. $summary" ;;
        esac
    elif [[ "$result" != MANUAL ]]; then
        apache_with_response "$result"
        if [[ "$result" == MANUAL ]]; then
            summary="선택한 HTTP 경로는 HTTPS로 전환하지만 다른 호스트나 설정은 확인되지 않았습니다. 호스트별 전환 설정과 응답을 확인하세요."
        fi
    elif [[ "$ap_result" == VULNERABLE ]]; then
        result=VULNERABLE
        summary="HTTPS로 전환하는 설정이 없는 HTTP 호스트가 있습니다."
    fi
    apache_save
}

ITEM_ID="WEB-21"
ITEM_NAME="HTTP 리디렉션"
SEVERITY="중"
GUIDELINE_PURPOSE="HTTP 차단 및 HTTPS로 Redirection 활성화를 통해 평문으로 전송되는 데이터를 암호화하여 공격자의 데이터 스니핑에 대비하기 위함"
GUIDELINE_THREAT="HTTP 통신은 암호화 전송이 아닌 평문 전송을 하므로 공격자가 스니핑을 시도할 경우 관리자의 ID, 비밀번호가 노출되어 악의적 사용자가 관리자 계정을 탈취할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="HTTP 접근 시 HTTPSRedirection이 활성화된 경우"
GUIDELINE_CRITERIA_BAD="HTTP 접근 시 HTTPSRedirection이 비활성화된 경우"
GUIDELINE_REMEDIATION="HTTP Redirection 활성화 설정"

diagnose_http_redirect
