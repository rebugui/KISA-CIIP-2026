#!/bin/bash
# KISA CIIP 2026 | Apache | WEB-08 | 업로드 및 다운로드 용량 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

# 검토한 모든 업로드 경로의 유효 LimitRequestBody 바이트 값을 인수로 전달합니다.
# 다운로드 경로의 실제 제한을 확인한 뒤 LIMITED, DISABLED, UNLIMITED 중 하나를 지정합니다.
download="${CIIP_APACHE_DOWNLOAD_LIMIT:-UNKNOWN}"
case "$download" in
    LIMITED|DISABLED|UNLIMITED) ;;
    *) download="UNKNOWN" ;;
esac
result="MANUAL"
status="수동진단"
summary="각 경로의 실제 LimitRequestBody 바이트 값 및 다운로드 경로의 제한을 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/web_transfer_limits.py" Apache "$download" "$@" 2>/dev/null)"; then
    read -r result limited unlimited unresolved <<< "$scan"
    evidence="업로드 제한 ${limited}건, 미제한 ${unlimited}건, 확인 필요 ${unresolved}건. 다운로드 ${download}"
    case "$result" in
        GOOD) status="양호"; summary="확인한 업로드와 다운로드 경로에 용량 통제가 적용됩니다." ;;
        VULNERABLE) status="취약"; summary="용량 제한이 없는 전송 설정을 확인했습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only transfer limit configuration review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
