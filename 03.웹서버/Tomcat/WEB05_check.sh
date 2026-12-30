#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-05
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 지정하지 않은 CGI/ISAPI 실행 제한
# @Description : 웹서비스 CGI 실행 제한 설정 여부 점검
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

ITEM_ID="WEB-05"
ITEM_NAME="지정하지 않은 CGI/ISAPI 실행 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="CGI 스크립트를 정해진 디렉터리에서만 실행되도록하여 악의적인 파일의 업로드 및 실행을 방지하기 위함"
GUIDELINE_THREAT="게시판이나 자료실과 같이 업로드되는 파일이 저장되는 디렉터리에 CGI 스크립트가 실행 가능한 경우 악의적인 파일을 업로드하고 이를 실행하여 시스템의 중요 정보가 노출될 수 있으며 침해 사고의 경로로 이용될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="CGI 스크립트를 사용하지 않거나 CGI 스크립트가 실행 가능한 디렉터리를 제한한 경우"
GUIDELINE_CRITERIA_BAD="CGI 스크립트를 사용하고 CGI 스크립트가 실행 가능한 디렉터리를 제한하지 않은 경우"
GUIDELINE_REMEDIATION="CGI 스크립트를 정해진 디렉터리 내에서만 실행할 수 있도록 설정"

diagnose() {
    local scope="partial" base tc_details=""
    local diagnosis_result="MANUAL" status="수동진단" summary
    local checked=0 enabled=0 incomplete=0 output=""

    # The base of the running instance comes first; otherwise the environment applies.
    if (( $# == 0 )); then tc_select_base; fi
    base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    if (( $# == 0 )) && [[ -n "${base}" ]]; then
        local -a deployed=()
        shopt -s nullglob
        deployed=("$base"/webapps/*/WEB-INF/web.xml)
        set -- "$base/conf/web.xml" ${deployed[@]+"${deployed[@]}"}
    fi

    if tomcat_scope_matches restricted "$@" 2>/dev/null && [[ -z "${tc_other:-}" ]]; then scope=complete; fi
    if command -v xsltproc >/dev/null 2>&1 &&
        output="$(web_evidence_details=1 inspect_tomcat_web_descriptors cgi "${scope}" "$@")"; then
        read -r diagnosis_result checked enabled incomplete <<< "${output}"
    fi

    case "${diagnosis_result}" in
        GOOD)
            status="양호"
            summary="지정된 전체 배포 서술자에서 점검 대상 설정을 확인했습니다."
            ;;
        *)
            if (( enabled )); then
                summary="CGI 매핑이 있습니다. 실행 디렉터리와 업로드 경로의 분리 및 쓰기 권한을 확인하세요."
            else
                summary="전체 배포 서술자와 CGI 매핑의 적용 범위를 확인하세요."
            fi
            ;;
    esac

    local coverage="일부 또는 미확인" evidence
    if [[ "$scope" == complete ]]; then coverage="전체"; fi
    tomcat_descriptor_evidence "$output" "CGI 매핑 활성" 건
    evidence+=$'\n'"- 확인 범위: $coverage"
    if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
    tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" \
        "$summary" "$evidence" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "${ITEM_ID}"
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
}

show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
check_disk_space
diagnose "$@"
