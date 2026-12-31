#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-21
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 중
# @Title       : HTTP 리디렉션
# @Description : HTTP에서 HTTPS로의 리디렉션 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

diagnose_http_redirect() {
    local host="${CIIP_HTTP_HOST:-}" port="${CIIP_HTTP_PORT:-80}"
    local path="${CIIP_HTTP_PATH:-/}" expected_host="${CIIP_HTTPS_HOST:-?$host}"
    local expected_port="${CIIP_HTTPS_PORT:-?443}" loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
    local result="MANUAL" status="수동진단" response_code scan evidence="- HTTP 접속 대상: 미지정 또는 입력 형식 오류"
    local summary="대상 가상 호스트와 루프백 리스너의 주소 및 포트를 확인하세요."

    if [[ -n "$host" ]] &&
        scan="$(web_redirect "$host" "$port" \
            "$path" "$expected_host" "$expected_port" "$loopback" 2>/dev/null)"; then
        read -r result response_code <<< "$scan"
        if [[ "$response_code" != 0 ]]; then
            evidence="- HTTP 응답 코드: ${response_code}"
        elif ! command -v curl >/dev/null; then
            evidence="- curl: 명령 없음"
        else
            evidence="- HTTP 응답 코드: 확인 불가 (유효한 응답 미확인)"
        fi
        case "$result" in
            GOOD)
                status="양호"
                summary="선택한 HTTP 경로에서 지정된 HTTPS 출처로 리디렉션합니다."
                ;;
            VULNERABLE)
                status="취약"
                summary="선택한 HTTP 경로가 지정된 HTTPS 출처로 리디렉션하지 않습니다."
                ;;
            MANUAL)
                summary="선택한 HTTP 경로에서 HTTPS 리디렉션 여부를 확인할 응답을 얻지 못했습니다."
                ;;
        esac
    fi

    nginx_collect redirect || :
    if [[ -z "$host" ]]; then
        result="$ng_result"
    else
        nginx_with_response "$result"
    fi
    nginx_status
    evidence+=$'\n'"$ng_details"
    case "$result" in
        GOOD) summary="확인한 설정 또는 HTTP 응답에서 HTTPS 전환을 확인했습니다." ;;
        VULNERABLE) summary="HTTPS로 전환하지 않는 HTTP 호스트가 있습니다." ;;
        *) summary="HTTP 리스너와 호스트별 조건부 전환, 실제 응답을 확인하세요." ;;
    esac
    if [[ -n "$host" ]]; then evidence+=$'\n- 확인 범위: 지정한 호스트의 한 경로 (다른 경로 및 가상 호스트 미확인)'; fi
    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_config Nginx
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
        "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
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
