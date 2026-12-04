#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-10
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 상
# @Title       : 불필요한프록시설정제한
# @Description : 불필요한 프록시 설정 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/apache_config_inventory.sh"

ITEM_ID="WEB-10"
ITEM_NAME="불필요한프록시설정제한"
SEVERITY="상"

GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

diagnose() {
    local count
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실제 Apache 주 설정과 포함 파일을 확인하세요."
    local proxy_pattern='^[[:blank:]]*(proxypass(match|reverse)?|proxyremote(match)?|balancermember)[[:blank:]]|^[[:blank:]]*proxyrequests[[:blank:]]+"?on([[:blank:]"]|$)|^[[:blank:]]*sethandler[[:blank:]]+"?proxy:|^[[:blank:]]*rewriterule[[:blank:]].*[[][[:blank:]]*([^]]*,[[:blank:]]*)?(p|proxy)[[:blank:]]*(,|[]])'
    if count="$(scan_apache_directives "$proxy_pattern")"; then
        evidence="프록시 지시자 ${count}건"
        if (( count )); then
            summary="프록시 설정의 적용 범위와 업무 필요성을 검토하세요."
        else
            result="GOOD"
            status="양호"
            summary="Apache 주 설정과 포함 파일에서 프록시 지시자를 찾지 못했습니다."
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "Apache DUMP_INCLUDES and proxy directive inventory" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
