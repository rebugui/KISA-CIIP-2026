#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-15
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹 서비스의 불필요한 스크립트 매핑 제거
# @Description : 웹 서비스의 불필요한 스크립트 매핑 제거 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-15"
ITEM_NAME="웹 서비스의 불필요한 스크립트 매핑 제거"
GUIDELINE_PURPOSE="웹 서비스에서 사용하지 않는 불필요 스크립트 매핑이 존재하는지 점검하여 잠재적 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 불필요한 스크립트 매핑을 제거하지 않은 경우, 버퍼오버플로우(Buffer Overflow), 서비스 거부 공격(Denial of Service), 크로스 사이트 스크립팅(Cross Site Scripting) 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 스크립트 매핑이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 스크립트 매핑이 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 스크립트 매핑 존재 여부 점검 및 제거 설정"

scope=incomplete

result="MANUAL"
status="수동진단"
summary="운영 web.xml 및 애플리케이션의 유효 매핑과 업무 필요성을 확인하세요."
evidence="- 서블릿 매핑 이름: 확인 불가"
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
tc_details=""
if (( $# == 0 )); then
    tc_select_base
    tc_inventory_apps
    if [[ -n "$tc_base" ]]; then
        set -- "$tc_base/conf/web.xml"
        for app in ${tc_apps[@]+"${tc_apps[@]}"}; do
            for file in "$app/WEB-INF/web.xml" "$app/WEB-INF/tomcat-web.xml"; do
                if [[ -e "$file" || -L "$file" ]]; then set -- "$@" "$file"; fi
            done
        done
    fi
fi
if scan="$(web_evidence_details=1 inspect_tomcat_web_descriptors mappings "$scope" "$@" 2>/dev/null)"; then
    tomcat_descriptor_evidence "$scan" "서블릿 매핑 이름" 개
    case "${CIIP_TOMCAT_MAPPING_REVIEW:-}" in
        APPROVED|UNAPPROVED) evidence+=$'\n'"- 담당자 입력: $CIIP_TOMCAT_MAPPING_REVIEW" ;;
    esac
fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
