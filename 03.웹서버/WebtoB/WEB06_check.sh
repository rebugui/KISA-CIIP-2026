#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-06 | 상위 디렉터리 접근 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-06"
ITEM_NAME="웹 서비스 상위 디렉터리 접근 제한 설정"
GUIDELINE_PURPOSE="상위 디렉터리 접근 제한 설정을 통해 비인가자의 특정 디렉터리에 대한 접근 및 열람을 제한하여 중요 파일 및 데이터를 보호하고,Unicode 버그 및 서비스 거부 공격 등을 방지하기 위함"
GUIDELINE_THREAT="상위 디렉터리로 이동하는 것이 가능할 경우 접근하고자하는 디렉터리의 하위 경로에서 상위로 이동하며 정보 탐색이 가능하여 중요 정보가 노출될 위험이 존재함 악의적인 목적을 가진 사용자가 중요 파일 및 디렉터리의 접근이 가능하여 데이터가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="상위 디렉터리 접근 기능을 제거한 경우"
GUIDELINE_CRITERIA_BAD="상위 디렉터리 접근 기능을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="상위 디렉터리 접근 기능 제거 설정"

if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi

result="MANUAL"
status="수동진단"
summary="적용 중인 WebtoB 5 http.m 사본을 지정하세요. 다른 버전은 해당 버전의 제한 설정을 확인하세요."
evidence=""
if [[ $# -gt 0 ]] && scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/webtob_upper_directory.py" "$@" 2>/dev/null)"; then
    read -r nodes enabled incomplete <<< "$scan"
    evidence="확인한 NODE ${nodes}개, UpperDirRestrict=Y ${enabled}개, 해석하지 못한 사본 ${incomplete}개"
    if (( nodes && nodes == enabled && ! incomplete )); then
        result="GOOD"
        status="양호"
        summary="제공된 WebtoB 5 사본의 NODE에서 UpperDirRestrict=Y를 확인했습니다."
    else
        summary="UpperDirRestrict=Y를 전체 범위에서 확인하지 못했습니다. 적용 버전과 URL Rewrite 등 대체 제한 정책을 확인하세요."
    fi
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only WebtoB NODE configuration inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
