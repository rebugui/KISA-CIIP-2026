#!/bin/bash
# @Last Updated: 2026-12-23
# @Severity: 상
# KISA CIIP 2026 | Tomcat | WEB-10 | 불필요한 프록시 설정 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-10"
ITEM_NAME="불필요한 프록시 설정 제한"
GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

# 운영 server.xml을 지정합니다. 커넥터, 애플리케이션 및 앞단의 실제 프록시 경로를 검토한 뒤
# CIIP_TOMCAT_PROXY_REVIEW에 APPROVED 또는 UNAPPROVED를 지정합니다.

result="MANUAL"
status="수동진단"
summary="운영 프록시 경로와 승인 목록을 확인하세요."
evidence="- 프록시 경로 또는 후보: 확인 불가"
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
supplied=$#
tc_details=""
if (( ! supplied )); then
    tc_select_base
    if [[ -n "$tc_base" ]]; then set -- "$tc_base/conf/server.xml"; fi
fi
if scan="$(web_evidence_details=1 CIIP_TOMCAT_PROXY_REVIEW= inspect_web_proxy_routes Tomcat "" "$@" 2>/dev/null)"; then
    read -r _ checked observed _ incomplete <<< "$scan"
    routes="${observed}건"
    if (( checked == 0 )); then routes="미확인"; fi
    evidence="- 확인한 설정: ${checked}개
- 프록시 경로 또는 후보: $routes
- 미승인 경로 건수: 미확인
- 확인 불가: ${incomplete}개"
    if (( ! checked )); then
        evidence="- 제출한 설정: $#개 (판독 결과 확인 불가)
- 프록시 경로 또는 후보: 미확인
- 미승인 경로 건수: 미확인
- 판독 실패: ${incomplete}개"
    fi
    tomcat_append_details "$scan"
    case "${CIIP_TOMCAT_PROXY_REVIEW:-}" in
        APPROVED|UNAPPROVED) evidence+=$'\n'"- 담당자 입력: $CIIP_TOMCAT_PROXY_REVIEW" ;;
    esac
    # Only the server.xml of the running instance shows that no route is configured.
    if (( ! supplied && tc_running && ! tc_partial && checked == 1 && ! observed && ! incomplete )); then
        result=GOOD status="양호"
        summary="실행 중인 Tomcat의 모든 Connector에 프록시 설정이 없습니다."
        evidence="- 확인한 설정: ${checked}개
- 프록시 경로 또는 후보: 0건"
        tomcat_append_details "$scan"
    fi
fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
