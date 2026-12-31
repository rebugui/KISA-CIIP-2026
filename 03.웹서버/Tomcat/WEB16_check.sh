#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-16
# @Category    : Server
# @Platform    : Tomcat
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
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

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
evidence="- 응답 헤더: 확인 불가 (증적 판독 실패)"
if scan="$(web_evidence_details=1 web_headers "$@" 2>/dev/null)"; then
    read -r result checked exposed incomplete <<< "$scan"
    evidence="- 확인한 증적: ${checked}개
- 서버 정보 노출: ${exposed}건
- 추가 확인: ${incomplete}개"
    if (( ! $# )); then
        evidence="- 응답 헤더: 확인 불가 (증적 미제출)"
    elif (( ! checked )); then
        evidence="- 응답 헤더: 확인 불가 (증적 판독 실패)"
    fi
    tomcat_append_details "$scan"
    case "$result" in
        GOOD) status="양호"; summary="제공된 정상 및 오류 헤더에서 버전이나 운영체제 정보가 보이지 않습니다." ;;
        VULNERABLE) status="취약"; summary="응답 헤더에 서버 버전, 운영체제 또는 실행 환경 식별 정보가 노출됩니다." ;;
    esac
fi
if [[ "$result" == GOOD ]] && tomcat_other_targets listeners "$#"; then
    result="MANUAL" status="수동진단"
    summary="확인하지 않은 다른 리스너·호스트·애플리케이션이 있을 수 있습니다. 대상별 응답을 확인하세요."
fi
# The settings explain the responses but do not decide the verdict. Run in a subshell so
# that the base found here stays away from the scope check above.
server_info_settings() {
    local file facts tag line first second third valves=0
    source "$SCRIPT_DIR/lib/running_scope.sh" || return 1
    tc_select_base
    if [[ -n "$tc_base" ]]; then
        file=$tc_base/conf/server.xml
        if facts=$(tomcat_facts server-info "$file") && [[ "$facts" == ROOT$'\t'Server$'\t'* ]]; then
            while IFS=$'\t' read -r tag line first second third; do
                first=${first#v} second=${second#v} third=${third#v}
                case "$tag" in
                    CONNECTOR)
                        if [[ -n "$second" ]]; then second="server=\"$second\""; else second="server 미설정"; fi
                        if [[ -n "$third" ]]; then third="xpoweredBy=\"$third\""; else third="xpoweredBy 미설정"; fi
                        tc_note "$file:$line Connector 포트 ${first:-미지정}: $second, $third" ;;
                    ERRORVALVE)
                        valves=1
                        if [[ -n "$first" ]]; then first="showServerInfo=\"$first\""; else first="showServerInfo 미설정"; fi
                        if [[ -n "$second" ]]; then second="showReport=\"$second\""; else second="showReport 미설정"; fi
                        tc_note "$file:$line ErrorReportValve: $first, $second" ;;
                esac
            done <<< "$facts"
            if (( ! valves )); then tc_note "$file ErrorReportValve: 미설정"; fi
        else tc_unknown "$file"; fi
    fi
    printf '%s' "$tc_details"
}
settings=$(server_info_settings)
if [[ -n "$settings" ]]; then evidence+=$'\n'"$settings"; fi
tomcat_append_xml_errors
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
