#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-10 | 프록시 경로 승인

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-10"
ITEM_NAME="불필요한 프 록 시 설정 제한"
GUIDELINE_PURPOSE="불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함"
GUIDELINE_THREAT="불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 Proxy 설정을 제한한 경우"
GUIDELINE_CRITERIA_BAD="불필요한 Proxy 설정을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="불필요한 Proxy 설정 존재 여부 점검 및 제한 설정"

# 운영 WebtoB 설정을 지정합니다. CIIP_WEBTOB_APPROVED_PROXY_ROUTES에
# 이름|경로|서버주소 형식의 승인 목록 파일을 지정합니다.

result="MANUAL"
status="수동진단"
summary="운영 프록시 경로와 승인 목록을 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/web_proxy_routes.py" WebtoB "${CIIP_WEBTOB_APPROVED_PROXY_ROUTES:-}" "$@" 2>/dev/null)"; then
    read -r result checked observed excess incomplete <<< "$scan"
    evidence="설정 ${checked}개, 프록시 경로 또는 후보 ${observed}건, 미승인 경로 ${excess}건, 확인 불가 ${incomplete}개"
    case "$result" in
        GOOD) status="양호"; summary="확인한 범위의 프록시 설정이 운영 승인 기준을 충족합니다." ;;
        VULNERABLE) status="취약"; summary="승인되지 않은 프록시 경로가 확인되었습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only reverse proxy configuration review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
