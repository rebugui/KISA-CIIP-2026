#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-17
# @Category    : Web Server
# @Platform    : Apache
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
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-17"
ITEM_NAME="웹 서비스 가상 디렉터리 삭제"
SEVERITY="중"

GUIDELINE_PURPOSE="불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함"
GUIDELINE_THREAT="불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 가상 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 가상 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정"

diagnose() {
    local count
    local result="MANUAL" status="수동진단" evidence="- 별칭 지시자: 확인 불가 (Apache 설정 조회 실패)"
    local summary="실제 Apache 주 설정과 포함 파일을 확인하세요."
    if count="$(scan_apache_directives '^[[:blank:]]*(alias|aliasmatch|scriptalias|scriptaliasmatch)[[:blank:]]')"; then
        evidence="- 별칭 지시자: ${count}건"
        if (( count )); then
            summary="확인한 별칭의 적용 범위와 업무 필요성을 검토하세요."
        else
            result="GOOD"
            status="양호"
            summary="Apache 주 설정과 포함 파일에서 별칭 지시자를 찾지 못했습니다."
        fi
    elif ! apache_inspection_executable >/dev/null; then
        evidence="- Apache 설정 조회 도구: 명령 없음"
    fi
    if [[ "$result" == GOOD ]] && apache_other_instance; then
        evidence+=$'\n- 확인 범위: 다른 Apache 인스턴스 확인 필요'
        result="MANUAL" status="수동진단"
        summary="실행 중이거나 구성된 다른 Apache 인스턴스를 확인하지 않았습니다. 대상 설정을 CIIP_APACHE_CONFIG로 지정해 점검하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
