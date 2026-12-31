#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | JEUS | WEB-16 | 웹 서비스 헤더 정보 노출 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
web_instance_scope || exit 1

ITEM_ID="WEB-16"
ITEM_NAME="웹 서비스 헤더 정보 노출 제한"
GUIDELINE_PURPOSE="HTTP 응답 헤더에서 웹 서버 버전 및 종류,OS 정보 등 웹 서버와 관련된 정보가 불필요하게 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="웹 서버 및 OS 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="HTTP 응답 헤더에서 웹 서버 정보가 노출되지 않는 경우"
GUIDELINE_CRITERIA_BAD="HTTP 응답 헤더에서 웹 서버 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="응답 헤더에 표시되는 정보를 최소한으로 제한하여 설정"

# 리스너 및 가상 호스트별로 정상(2xx)과 오류(4xx/5xx)의 원본 헤더 블록을
# 빈 줄 구분을 유지한 채 한 파일로 저장한 뒤, 대상 범위의 모든 파일을 전달합니다.
result="MANUAL"
status="수동진단"
summary="정상 응답과 오류 응답의 운영 헤더를 가상 호스트별로 확인하세요."
evidence="- 응답 헤더: 확인 불가"
command_none "저장 응답 파일 없음 또는 읽기 불가"
if scan="$(web_evidence_details=1 web_headers "$@" 2>/dev/null)"; then
    read -r result checked exposed incomplete <<< "$scan"
    printf -v evidence -- '- 확인한 증적: %s개\n- 서버 정보 노출: %s건\n- 확인 필요: %s개' "$checked" "$exposed" "$incomplete"
    if (( ! $# )); then evidence="- 서버 정보 노출: 입력 없음, 확인 불가"; fi
    if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
    case "$result" in
        GOOD) status="양호"; summary="제공된 정상 및 오류 헤더에서 버전이나 운영체제 정보가 보이지 않습니다." ;;
        VULNERABLE) status="취약"; summary="응답 헤더에 서버 버전, 운영체제 또는 실행 환경 식별 정보가 노출됩니다." ;;
    esac
fi
if [[ "${checked:-0}" != 0 ]]; then
    evidence+=$'\n- 확인 범위: 지정한 헤더 증적만 점검했습니다. 증적이 없는 리스너·가상 호스트의 응답은 점검하지 않았습니다.'
fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_jeus_headers
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
