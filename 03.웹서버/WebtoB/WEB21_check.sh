#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-21 | HTTP 리디렉션

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
web_instance_scope || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1

# Send a read-only HTTP request to an explicitly selected loopback virtual host.

diagnose_http_redirect() {
    local host="${CIIP_HTTP_HOST:-}" port="${CIIP_HTTP_PORT:-80}"
    local path="${CIIP_HTTP_PATH:-/}" expected_host="${CIIP_HTTPS_HOST:-?$host}"
    local expected_port="${CIIP_HTTPS_PORT:-?443}" loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
    local result="MANUAL" status="수동진단" response_code scan evidence=""
    local summary="대상 가상 호스트와 루프백 리스너의 주소 및 포트를 확인하세요."

    command_none "HTTP 확인 입력 없음 또는 형식 오류"
    evidence="- HTTP 응답 코드: 확인 불가"
    if [[ -z "$host" ]]; then
        evidence="- 대상 가상 호스트: 미지정"
    elif ! command -v curl >/dev/null 2>&1; then
        evidence="- curl: 명령 없음"
        command_none "curl 명령 없음"
    fi
    if [[ -n "$host" ]] &&
        scan="$(web_redirect "$host" "$port" \
            "$path" "$expected_host" "$expected_port" "$loopback" 2>/dev/null)"; then
        read -r result response_code <<< "$scan"
        if [[ "$response_code" != 0 ]]; then
            evidence="- HTTP 응답 코드: ${response_code}"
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

    webtob_host_setting redirect
    webtob_with_response "$result" "$host"
    evidence+="$host_details"
    if [[ "$host_basis" == file ]]; then
        case "$result" in
            GOOD) summary="http.m의 모든 HTTP NODE와 VHOST가 HTTPS로 전환하도록 설정돼 있습니다." ;;
            VULNERABLE) summary="http.m에 HTTPS로 전환하는 HTTP NODE나 VHOST가 없습니다." ;;
        esac
    elif [[ "$host_basis" == conflict ]]; then
        summary="선택한 HTTP 경로는 HTTPS로 전환하지만 http.m에 전환 설정이 없습니다. 전환하는 위치와 적용 범위를 확인하세요."
    fi
    if [[ "$result" == GOOD && "$host_verdict" != GOOD ]] && webtob_other_hosts; then
        evidence+=$'\n- 확인 범위: 전체 가상 호스트의 응답 확인 불가'
        result="MANUAL" status="수동진단"
        summary="여러 가상 호스트가 구성돼 있어 확인하지 않은 호스트가 있을 수 있습니다. 호스트별 응답을 확인하세요."
        [[ -n "${CIIP_WEBTOB_CONFIG:-}" ]] || summary="실행 중인 WebtoB의 가상 호스트 구성을 확인하지 않았습니다. CIIP_WEBTOB_CONFIG에 운영 설정을 지정하세요."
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
