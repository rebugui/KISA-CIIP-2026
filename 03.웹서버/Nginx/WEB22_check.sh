#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-22
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 하
# @Title       : 에러 페이지 관리
# @Description : 커스텀 에러 페이지 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

ITEM_ID="WEB-22"
ITEM_NAME="에러 페이지 관리"
GUIDELINE_PURPOSE="에러 페이지에서 웹 서버 버전 및 종류, OS 정보 등 웹 서버와 관련된 불필요한 정보 및 에러 코드를 통한 기술적 취약점이 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="에러 페이지에서 불필요한 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점 등을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함 필수 에러 코드에 대해 일원화된 에러 페이지로 관리하지 않는 경우 에러 코드를 통해 각종 정보 유추의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 에러 페이지가 별도로 지정된 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 에러 페이지가 별도로 지정되지 않거나 에러 발생 시 중요 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="필수 에러 코드에 대해 일원화된 에러 페이지 사용 및 에러 페이지 내 불필요 정보 노출 제한 설정"

# 리스너·가상 호스트·애플리케이션별로 실행합니다. 기본 점검 코드는 404와 500입니다.
# 실제 운영에서 필요한 코드 목록은 --required 403 404 500처럼 지정합니다.
# 승인된 오류 페이지 본문과 수집한 HTTP 응답(헤더 및 본문)을 비교합니다.
# 대상 server 블록의 error_page 설정을 확인하고 --case CODE APPROVED RESPONSE를 반복합니다.
# 제품 기본 페이지가 반환되는 것으로 확인된 코드는 --default CODE RESPONSE로 지정합니다.
codes="404 500"
if [[ "${1:-}" == --required ]]; then
    codes=""
    for code in "${@:2}"; do
        [[ "$code" =~ ^[45][0-9][0-9]$ ]] || break
        codes+="${codes:+ }$code"
    done
fi
nginx_collect errors "$codes" || :
result="$ng_result"
evidence="$ng_details"$'\n'"- 점검 코드: ${codes:-확인 불가}"
if (( $# )) && [[ "$*" != "--required $codes" ]]; then
    if scan="$(web_evidence_details=1 web_error_pages "$@" 2>/dev/null)"; then
        read -r response required checked bad incomplete <<< "$scan"
        evidence+=$'\n'"- 승인 내용 일치: $checked개, 기본 페이지 또는 정보 노출: $bad건, 추가 확인: $incomplete건"
        if [[ "$scan" == *$'\n'* ]]; then evidence+=$'\n'"${scan#*$'\n'}"; fi
        nginx_with_response "$response"
    else
        evidence+=$'\n- 오류 응답: 입력 또는 판독 실패'
        nginx_with_response MANUAL
    fi
else
    evidence+=$'\n- 오류 응답: 미제출'
fi
nginx_status
case "$result" in
    GOOD) summary="확인한 설정 또는 제출 응답에서 필수 오류 코드별 별도 페이지를 확인했습니다." ;;
    VULNERABLE) summary="오류 페이지 지정이 없거나 제출 응답에서 기본 페이지 또는 정보 노출이 확인됐습니다." ;;
    *) summary="오류 코드별 페이지 설정과 실제 응답을 대조하세요." ;;
esac
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_config Nginx
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
