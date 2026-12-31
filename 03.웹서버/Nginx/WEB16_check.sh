#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-16
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 중
# @Title       : 웹 서비스 헤더 정보 노출 제한
# @Description : HTTP 응답 헤더에서 웹서버 버전 정보 등 불필요한 정보 노출 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

ITEM_ID="WEB-16"
ITEM_NAME="웹 서비스 헤더 정보 노출 제한"
GUIDELINE_PURPOSE="HTTP 응답 헤더에서 웹 서버 버전 및 종류,OS 정보 등 웹 서버와 관련된 정보가 불필요하게 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="웹 서버 및 OS 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="HTTP 응답 헤더에서 웹 서버 정보가 노출되지 않는 경우"
GUIDELINE_CRITERIA_BAD="HTTP 응답 헤더에서 웹 서버 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="응답 헤더에 표시되는 정보를 최소한으로 제한하여 설정"

# 리스너 및 가상 호스트별로 정상(2xx)과 오류(4xx/5xx)의 원본 헤더 블록을
# 빈 줄 구분을 유지한 채 한 파일로 저장한 뒤, 대상 범위의 모든 파일을 전달합니다.
nginx_collect server_tokens || :
result="$ng_result"
evidence="$ng_details"$'\n- 앞단 서버의 헤더 변환 여부: 미확인'
if (( $# )); then
    if scan="$(web_evidence_details=1 web_headers "$@" 2>/dev/null)"; then
        read -r response checked exposed incomplete <<< "$scan"
        evidence+=$'\n'"- 확인한 증적: $checked개, 서버 정보 노출: $exposed건, 확인 필요: $incomplete개"
        if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
        nginx_with_response "$response" "$#"
    else
        evidence+=$'\n- 응답 헤더: 판독 실패'
        nginx_with_response MANUAL
    fi
else
    evidence+=$'\n- 응답 헤더 파일: 미지정'
fi
nginx_status
case "$result" in
    GOOD) summary="확인한 설정 또는 제출 응답에서 버전 정보가 노출되지 않습니다." ;;
    VULNERABLE) summary="적용 설정 또는 제출 응답에서 버전 정보 노출을 확인했습니다." ;;
    *) summary="서버별 설정과 정상·오류 응답의 버전 노출 여부를 대조하세요." ;;
esac
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_config Nginx
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
