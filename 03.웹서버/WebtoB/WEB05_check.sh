#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | WebtoB | WEB-05 | 지정하지 않은 CGI/ISAPI 실행 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1


ITEM_ID="WEB-05"
ITEM_NAME="지정하지 않은 CGI/ISAPI 실행 제한"
GUIDELINE_PURPOSE="CGI 스크립트를 정해진 디렉터리에서만 실행되도록하여 악의적인 파일의 업로드 및 실행을 방지하기 위함"
GUIDELINE_THREAT="게시판이나 자료실과 같이 업로드되는 파일이 저장되는 디렉터리에 CGI 스크립트가 실행 가능한 경우 악의적인 파일을 업로드하고 이를 실행하여 시스템의 중요 정보가 노출될 수 있으며 침해 사고의 경로로 이용될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="CGI 스크립트를 사용하지 않거나 CGI 스크립트가 실행 가능한 디렉터리를 제한한 경우"
GUIDELINE_CRITERIA_BAD="CGI 스크립트를 사용하고 CGI 스크립트가 실행 가능한 디렉터리를 제한하지 않은 경우"
GUIDELINE_REMEDIATION="CGI 스크립트를 정해진 디렉터리 내에서만 실행할 수 있도록 설정"

# 운영 http.m 또는 WebtoB 6 JSON·YAML 설정 사본을 전달합니다.
# CGI·FastCGI 실행 경로를 검토한 경우 CIIP_WEBTOB_CGI_SCOPE를 RESTRICTED 또는 UNRESTRICTED로 지정합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 설정의 서비스 그룹, 처리 프로세스, 요청 경로 및 실행 범위를 확인하세요."
evidence="- CGI 설정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(webtob_handler CGI "${CIIP_WEBTOB_CGI_SCOPE:-}" "$@" 2>/dev/null)"; then
    read -r result checked active candidates incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 설정 파일: %s개\n- 처리 서버 연결이 있는 설정 파일: %s개\n- 관련 선언이 있는 설정 파일: %s개\n- 확인 필요: %s개' \
        "$checked" "$active" "$candidates" "$incomplete"
    if (( ! $# )); then evidence="- CGI 연결: 입력 없음, 확인 불가"; fi
    case "${CIIP_WEBTOB_CGI_SCOPE:-}" in
        RESTRICTED|UNRESTRICTED) evidence+=$'\n'"- CGI 범위 담당자 입력: ${CIIP_WEBTOB_CGI_SCOPE}" ;;
    esac
    case "$result" in
        GOOD) status="양호"; summary="확인된 CGI 설정이 가이드의 사용 제한 기준에 부합합니다." ;;
        VULNERABLE) status="취약"; summary="가이드 기준에 어긋나는 CGI 동작 설정이 확인됐습니다." ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" 적용된 설정 사본과 점검 범위를 대조하세요."
fi
webtob_append_details "$scan"
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_wtb "$@"
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
