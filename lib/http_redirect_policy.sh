#!/bin/bash
# Send a read-only HTTP request to an explicitly selected loopback virtual host.

diagnose_http_redirect() {
    local host="${CIIP_HTTP_HOST:-}" port="${CIIP_HTTP_PORT:-80}"
    local path="${CIIP_HTTP_PATH:-/}" expected_host="${CIIP_HTTPS_HOST:-$host}"
    local expected_port="${CIIP_HTTPS_PORT:-443}" loopback="${CIIP_HTTP_LOOPBACK:-127.0.0.1}"
    local result="MANUAL" status="수동진단" response_code scan evidence=""
    local summary="대상 가상 호스트와 루프백 리스너의 주소 및 포트를 확인하세요."

    if [[ -n "$host" ]] &&
        scan="$(python3 "${LIB_DIR}/http_redirect_check.py" "$host" "$port" \
            "$path" "$expected_host" "$expected_port" "$loopback" 2>/dev/null)"; then
        read -r result response_code <<< "$scan"
        if [[ "$response_code" != 0 ]]; then
            evidence="HTTP 응답 코드 ${response_code}"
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

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "local HTTP response and Location inspection" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
        "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
