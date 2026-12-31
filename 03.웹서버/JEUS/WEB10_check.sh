#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 상
# KISA CIIP 2026 | JEUS | WEB-10 | 불필요한 프록시 설정 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/jeus.sh" || exit 1
web_instance_scope || exit 1


ITEM_ID="WEB-10"
ITEM_NAME="불필요한 프록시 설정 제한"
GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

# 운영 web.xml을 지정합니다. 앱 코드까지 포함해 실제 프록시 경로를 검토한 뒤
# CIIP_JEUS_PROXY_REVIEW에 APPROVED 또는 UNAPPROVED를 지정합니다.

result="MANUAL"
status="수동진단"
summary="운영 프록시 경로와 승인 목록을 확인하세요."
evidence="- 프록시 경로: 확인 불가"
command_none "입력 파일 없음 또는 읽기 불가"
if scan="$(jeus_proxy JEUS "" "$@" 2>/dev/null)"; then
    read -r _ checked observed excess incomplete <<< "$scan"
    printf -v evidence -- '- 설정: %s개\n- 프록시 경로 후보: %s건\n- 확인 불가: %s개' "$checked" "$observed" "$incomplete"
    if (( ! $# )); then evidence="- 프록시 경로: 입력 없음, 확인 불가"; fi
    case "${CIIP_JEUS_PROXY_REVIEW:-}" in
        APPROVED|UNAPPROVED) evidence+=$'\n'"- 담당자 입력: ${CIIP_JEUS_PROXY_REVIEW}" ;;
    esac
fi
if [[ "$result" == MANUAL ]] && ! command -v xsltproc >/dev/null 2>&1; then
    evidence+=$'\n- xsltproc: 명령 없음\n'"- 읽을 수 있는 입력 파일: $(web_readable_input_count "$@")개"
    command_none "xsltproc 명령 없음"
    summary+=" XML 판독 도구가 없어 해당 설정을 자동 해석하지 못했습니다. 설정 근거를 대조하세요."
fi
jeus_append_details "$scan"
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_proxy
fi
if ciip_reference_begin; then
    evidence+="$(jeus_domain_notes proxy '프록시 후보' "$@" 2>/dev/null || printf '\n- 참고 프록시 후보: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
