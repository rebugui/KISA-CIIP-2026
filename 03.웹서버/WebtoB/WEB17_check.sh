#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-17 | 가상 디렉터리 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-17"
ITEM_NAME="웹 서비스 가상 디렉터리 삭제"
GUIDELINE_PURPOSE="불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함"
GUIDELINE_THREAT="불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="불필요한 가상 디렉터리가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="불필요한 가상 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정"

# 운영 설정을 전달합니다. 승인 목록은 CIIP_WEBTOB_APPROVED_ALIASES에 지정합니다.
# 목록은 이름<TAB>URI<TAB>실제 경로 형식입니다. 승인된 별칭이 없다면 빈 파일을 사용합니다.
if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi
result="MANUAL"
status="수동진단"
summary="운영 설정의 전체 별칭과 승인된 가상 디렉터리 목록을 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/webtob_virtual_directories.py" "${CIIP_WEBTOB_APPROVED_ALIASES:-}" "$@" 2>/dev/null)"; then
    read -r result checked declared excess incomplete <<< "$scan"
    evidence="설정 ${checked}개, 가상 디렉터리 선언 ${declared}개, 미승인 ${excess}개, 확인 필요 ${incomplete}개"
    case "$result" in
        GOOD) status="양호"; summary="제공된 설정에 승인 범위를 벗어나는 가상 디렉터리가 없습니다." ;;
        VULNERABLE) status="취약"; summary="제공된 설정에 승인 목록에 없는 가상 디렉터리 선언이 있습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only WebtoB virtual directory review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
