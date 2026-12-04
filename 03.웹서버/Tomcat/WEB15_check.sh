#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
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
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"


ITEM_ID="WEB-15"
ITEM_NAME="웹 서비스의 불필요한 스크립트 매핑 제거"
GUIDELINE_PURPOSE="웹 서비스에서 사용하지 않는 불필요 스크립트 매핑이 존재하는지 점검하여 잠재적 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 불필요한 스크립트 매핑을 제거하지 않은 경우, 버퍼오버플로우(Buffer Overflow), 서비스 거부 공격(Denial of Service), 크로스 사이트 스크립팅(Cross-Site Scripting) 등의 공격 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 스크립트 매핑이 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 스크립트 매핑이 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 스크립트 매핑 존재 여부 점검 및 제거 설정"

scope=incomplete
[[ "${CIIP_TOMCAT_MAPPING_SCOPE:-}" != complete ]] || scope=complete
result="MANUAL"
status="수동진단"
summary="운영 web.xml 및 애플리케이션의 유효 매핑과 업무 필요성을 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_web_descriptors.py" mappings "$scope" "$@" 2>/dev/null)"; then
    read -r result checked findings incomplete <<< "$scan"
    evidence="서술자 ${checked}개, 서블릿 매핑 이름 ${findings}개, 확인 필요 ${incomplete}건"
    if (( checked && findings )) && [[ "${CIIP_TOMCAT_MAPPING_REVIEW:-}" == UNAPPROVED ]]; then
        result="VULNERABLE"
    elif (( checked && ! incomplete )) && [[ "$scope" == complete && "${CIIP_TOMCAT_MAPPING_REVIEW:-}" == APPROVED ]]; then
        result="GOOD"
    fi
    case "$result" in
        GOOD) status="양호"; summary="확인한 범위에 불필요한 서블릿 매핑이 없습니다." ;;
        VULNERABLE) status="취약"; summary="확인한 범위에 승인되지 않은 서블릿 매핑이 있습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only Tomcat descriptor inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
