#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-17
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 웹 서비스 가상 디렉터리 삭제
# @Description : 불필요한 가상 디렉토리 삭제 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/deployment_scope.sh" || exit 1
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1

ITEM_ID="WEB-17"
ITEM_NAME="웹 서비스 가상 디렉터리 삭제"
SEVERITY="중"

GUIDELINE_PURPOSE="불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함"
GUIDELINE_THREAT="불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 가상 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 가상 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정"

scope=partial
tc_details=""
if (( $# == 0 )); then
    # The base of the running instance comes first; otherwise the environment applies.
    tc_select_base
    base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    if [[ -n "$base" ]]; then
        shopt -s nullglob
        tc_auto_descriptors "$base" context
        set -- "$base/conf/server.xml" "$base/conf/context.xml" \
            "$base"/conf/*/*/*.xml ${tc_files[@]+"${tc_files[@]}"}
    fi
fi
if tomcat_scope_matches context "$@" 2>/dev/null && [[ -z "${tc_other:-}" ]]; then scope=complete; fi
result="MANUAL"
status="수동진단"
summary="활성 Context와 가상 디렉터리의 업무 필요성을 확인하세요."
evidence="- 명시적 Context 경로: 확인 불가"
if scan="$(web_evidence_details=1 inspect_tomcat_web_descriptors contexts "$scope" "$@" 2>/dev/null)"; then
    read -r result checked contexts incomplete <<< "$scan"
    tomcat_descriptor_evidence "$scan" "명시적 Context 경로" 건
    if [[ "$result" == GOOD ]]; then
        status="양호"
        summary="검토한 전체 서술자에 별도로 지정된 docBase 또는 Context 경로가 없습니다."
    fi
fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
tomcat_append_xml_errors
if ciip_reference_begin; then
    evidence+="$(tc_context_notes "$@" 2>/dev/null || printf '\n- 참고 Context: 확인 불가')"
    ciip_reference_end
else
    evidence+=$'\n- 참고 자료: 확인 불가 (임시 저장 실패)'
fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
