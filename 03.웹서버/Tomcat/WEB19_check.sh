#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-19
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 웹 서비스 SSI(Server Side Includes)사용 제한
# @Description : SSI(Server Side Includes) 사용 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/deployment_scope.sh" || exit 1

ITEM_ID="WEB-19"
ITEM_NAME="웹 서비스 SSI(Server Side Includes)사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 내 SSI 사용을 제한하여 불법적인 데이터 접근을 차단하여 웹 서버의 보안을 강화하기 위함"
GUIDELINE_THREAT="웹 서비스 내 SSI 사용을 제한하지 않을 경우, 공격자가 SSI 기능을 이용하여 시스템 명령 실행 및 중요 파일 탈취 등 공격이 가능하며, 이를 통해 서버 시스템 침해, 데이터 유출 등이 발생할 위험이 존재함 SSI 공격 시 HTML 페이지에 스크립트를 삽입하거나 원격으로 코드를 실행하여 웹 서비스를 악용할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 SSI 사용 설정이 비활성화되어 있는 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 SSI 사용 설정이 활성화되어 있는 경우"
GUIDELINE_REMEDIATION="웹 서비스 내 불필요한 SSI 사용 제한 설정"

scope=partial
if (( $# == 0 )) || tomcat_scope_matches web "$@" 2>/dev/null; then
    source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
    tc_mapping_result ssi SSI
    tomcat_append_xml_errors
    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_tomcat "$@"
    fi
    tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
    exit 0
fi
result="MANUAL"
status="수동진단"
summary="전체 배포 서술자와 SSI 서블릿·필터 적용 범위를 확인하세요."
evidence="- SSI 매핑: 확인 불가"
if scan="$(inspect_tomcat_web_descriptors ssi "$scope" "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete <<< "$scan"
    evidence="- 확인한 배포 서술자: ${checked}개
- SSI 매핑: ${enabled}건
- 추가 확인: ${incomplete}건"
    case "$result" in
        VULNERABLE) status="취약"; summary="점검한 배포 서술자에 SSI 서블릿 또는 필터 매핑이 있습니다." ;;
        GOOD) status="양호"; summary="제공한 전체 배포 서술자에 SSI 매핑이 없습니다." ;;
    esac
fi
tomcat_append_xml_errors
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
