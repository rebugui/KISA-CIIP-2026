#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-04
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹 서비스 디렉터리 리 스팅 방지 설정
# @Description : 디렉터리 리스팅 기능 차단 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/deployment_scope.sh" || exit 1
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1

ITEM_ID="WEB-04"
ITEM_NAME="웹 서비스 디렉터리 리 스팅 방지 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스 팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스 팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

diagnose() {
    local scope="partial" base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    local diagnosis_result="MANUAL" status="수동진단" summary
    local checked=0 enabled=0 incomplete=0 output=""
    local evidence="- 테스트 파일 목록: 확인 불가"

    if [[ "${1:-}" == "--listing-response" ]]; then
        shift
        if (( $# >= 2 )) &&
            output="$(web_index --tomcat "$@" 2>/dev/null)" &&
            [[ "$output" == "VULNERABLE" ]]; then
            diagnosis_result="VULNERABLE"
            status="취약"
            summary="실제 디렉터리 응답에서 테스트 파일 목록이 노출됩니다."
            evidence="- 테스트 파일 목록: 노출"
        else
            summary="제출한 응답에서 테스트 파일 목록을 확인하지 못했습니다."
        fi
        save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" "$summary" "$evidence" \
            "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
            "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
        verify_result_saved "$ITEM_ID"
        return
    fi

    local matched=1
    if (( $# )); then
        matched=0
        tomcat_scope_matches web "$@" 2>/dev/null || matched=$?
    fi
    if (( $# == 0 || matched == 0 )); then
        source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
        local result
        tc_mapping_result listings '디렉터리 리스팅'
        tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
            "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
            "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
        verify_result_saved "$ITEM_ID"
        show_diagnosis_complete "$ITEM_ID" "$result"
        return
    fi

    if (( matched == 0 || matched == 2 )); then scope=complete; fi
    if command -v xsltproc >/dev/null 2>&1 &&
        output="$(inspect_tomcat_web_descriptors listings "${scope}" "$@")"; then
        read -r diagnosis_result checked enabled incomplete <<< "${output}"
    fi
    if (( matched == 2 )) && [[ "${diagnosis_result}" == GOOD ]]; then diagnosis_result=MANUAL; fi
    if (( matched == 2 )); then scope=partial; fi

    case "${diagnosis_result}" in
        GOOD)
            status="양호"
            summary="지정된 전체 배포 서술자에서 점검 대상 설정을 확인했습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="배포 서술자에 디렉터리 리스팅이 활성화되어 있습니다."
            ;;
        *)
            summary="설정 범위 또는 활성 설정의 적용 조건을 수동으로 확인하세요."
            ;;
    esac

    local coverage="일부 또는 미확인"
    if [[ "$scope" == complete ]]; then coverage="전체"; fi
    evidence="- 확인한 배포 서술자: ${checked}개
- 디렉터리 리스팅 활성: ${enabled}건
- 추가 확인: ${incomplete}건
- 확인 범위: $coverage"
    tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" \
        "$summary" "$evidence" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "${ITEM_ID}"
    show_diagnosis_complete "${ITEM_ID}" "${diagnosis_result}"
}

show_diagnosis_start "${ITEM_ID}" "${ITEM_NAME}"
check_disk_space
diagnose "$@"
