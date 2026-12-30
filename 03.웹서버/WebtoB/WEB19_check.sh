#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-19 | 웹 서비스 SSI(Server Side Includes)사용 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1

source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/webtob.sh" || exit 1


ITEM_ID="WEB-19"
ITEM_NAME="웹 서비스 SSI(Server Side Includes)사용 제한"
GUIDELINE_PURPOSE="웹 서비스 내 SSI 사용을 제한하여 불법적인 데이터 접근을 차단하여 웹 서버의 보안을 강화하기 위함"
GUIDELINE_THREAT="웹 서비스 내 SSI 사용을 제한하지 않을 경우, 공격자가 SSI 기능을 이용하여 시스템 명령 실행 및 중요 파일 탈취 등 공격이 가능하며, 이를 통해 서버 시스템 침해, 데이터 유출 등이 발생할 위험이 존재함 SSI 공격 시 HTML 페이지에 스크립트를 삽입하거나 원격으로 코드를 실행하여 웹 서비스를 악용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 SSI 사용 설정이 비활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 SSI 사용 설정이 활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 불필요한 SSI 사용 제한 설정"

# 적용된 WebtoB 5 http.m을 전달합니다. WebtoB 6 설정은 수동으로 확인합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 설정의 서비스 그룹, 처리 프로세스, 요청 경로 및 실행 범위를 확인하세요."
evidence="- SSI 설정: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(webtob_handler SSI "" "$@" 2>/dev/null)"; then
    read -r result checked active candidates incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 설정 파일: %s개\n- 처리 서버 연결이 있는 설정 파일: %s개\n- 관련 선언이 있는 설정 파일: %s개\n- 확인 필요: %s개' \
        "$checked" "$active" "$candidates" "$incomplete"
    if (( ! $# )); then evidence="- SSI 연결: 입력 없음, 확인 불가"; fi
    case "$result" in
        GOOD) status="양호"; summary="확인된 SSI 설정이 가이드의 사용 제한 기준에 부합합니다." ;;
        VULNERABLE) status="취약"; summary="가이드 기준에 어긋나는 SSI 동작 설정이 확인됐습니다." ;;
    esac
fi
if [[ "$result" == MANUAL && $# -gt 0 ]]; then
    evidence+=$'\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    summary+=" WebtoB 6 JSON·YAML의 SSI 동작은 제품 버전과 적용 중인 처리기 설정을 확인하세요."
fi
webtob_append_details "$scan"
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
