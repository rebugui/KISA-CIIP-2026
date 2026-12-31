#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-25
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 주기적 보안 패치 및 벤더 권고 사항 적용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1

ITEM_ID="WEB-25"
ITEM_NAME="주기적 보안 패치 및 벤더 권고 사항 적용"
SEVERITY="상"

GUIDELINE_PURPOSE="주기적인 최신 보안 패치를 통해 보안성 및 시스템 안정성을 확보하기 위함"
GUIDELINE_THREAT="주기적으로 최신 보안 패치를 적용하지 않을 경우, 알려진 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고 발생 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="최신 보안 패치가 적용되어 있으며, 패치 적용 정책을 수립하여 주기적인 패치 관리를 하는 경우"
GUIDELINE_CRITERIA_BAD="최신 보안 패치가 적용되어 있지 않거나 패치 적용 정책을 수립 및 주기적인 패치 관리를 하지 않는 경우"
GUIDELINE_REMEDIATION="패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수립 및 적용하도록 설정"

home="${CATALINA_HOME:-}"
web_source=("${home%/}/bin/catalina.sh" version)
version_output=""
have_notes=0
if source "$SCRIPT_DIR/lib/web_notes.sh"; then have_notes=1; fi
version_filter='!found && match($0,/Server[[:blank:]]+number:[[:blank:]]+[0-9]+[.][0-9]+[.][0-9]+([.][0-9]+)?/) {print substr($0,RSTART,RLENGTH); found=1}'
evidence="- 설치본 버전: 확인 불가"
summary="Tomcat 설치 위치와 실제 실행 버전 및 정기 패치 이력을 확인하세요."
read_version() {
    local captured rc=0
    # 버전은 최초 표준 출력으로 판독한다. 참고 기록의 저장 실패는 판정에 영향을 주지 않는다.
    if (( ! have_notes )); then
        output="$(ciip_web_filter awk "$version_filter" 2>/dev/null)" || return 1
        return 0
    fi
    captured="$(LC_ALL=C "${web_source[@]}" </dev/null 2>/dev/null | wn_read_text)" || rc=$?
    if (( rc == 0 )); then
        output="$(LC_ALL=C awk "$version_filter" <<< "$captured")" || rc=$?
    fi
    if ciip_reference_begin; then
        version_output="$(ciip_web_output "LC_ALL=C $(command_quote "${web_source[0]}") version" version_report "$rc" 2>/dev/null)" || :
        ciip_reference_end
    fi
    return "$rc"
}

version_report() {
    if [[ -n "$captured" ]]; then printf '%s\n' "$captured" || return 1; fi
    return "$1"
}

if [[ "$home" == /* && -f "${home%/}/bin/catalina.sh" && -x "${home%/}/bin/catalina.sh" ]] &&
    read_version &&
    [[ "$output" =~ Server[[:blank:]]+number:[[:blank:]]+([0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
    evidence="- 설치본 버전: ${BASH_REMATCH[1]}"
    summary="조회한 설치본 버전을 실제 실행 버전, 공급사 보안 권고 및 정기 패치 이력과 대조하세요."
elif [[ -z "$home" ]]; then
    # Files of the running installation are only read. A path from a command line is never run.
    tc_select_base
    if [[ -n "$tc_home" ]]; then
        info=$(tomcat_installed_info "$tc_home")
        if [[ "$info" =~ (Tomcat/|Version[[:blank:]]+)([0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?) ]]; then
            evidence="- 설치본 버전: ${BASH_REMATCH[2]}"
            summary="실행 중인 Tomcat의 설치 폴더에서 읽은 버전을 공급사 보안 권고 및 정기 패치 이력과 대조하세요."
        fi
        tc_note "실행 중인 Tomcat의 설치 폴더: $tc_home"
    fi
    evidence+=$'\n'"$tc_details"
fi

if (( have_notes )); then
    web_notes wn_version Tomcat "$home"
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
