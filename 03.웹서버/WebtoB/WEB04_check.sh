#!/bin/bash
# KISA CIIP 2026 | WebtoB | WEB-04 | 디렉터리 리스팅 방지

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-04"
ITEM_NAME="웹 서비스 디렉터리 리 스팅 방지 설정"
GUIDELINE_PURPOSE="웹 서버에 대한 디렉터리 리스 팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함"
GUIDELINE_THREAT="디렉터리 리스 팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="디렉터리 리스팅이 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="디렉터리 리스팅이 설정된 경우"
GUIDELINE_REMEDIATION="디렉터리 리스팅 기능 차단 설정"

if [[ $# == 0 && -n "${CIIP_WEBTOB_CONFIG:-}" ]]; then
    set -- "$CIIP_WEBTOB_CONFIG"
fi

result="MANUAL"
status="수동진단"
summary="실행 인스턴스의 http.m 또는 WebtoB 6 JSON·YAML 설정 사본 경로를 지정하세요. Python 3이 필요하며 YAML은 PyYAML도 필요합니다."
evidence=""
if [[ $# -gt 0 ]] && scan="$(python3 "${LIB_DIR}/webtob_directory_indexing.py" "$@" 2>/dev/null)"; then
    read -r result checked enabled incomplete <<< "$scan"
    evidence="확인한 설정 사본 ${checked}개, 리스팅 허용 ${enabled}개, 확인 불가 ${incomplete}개"
    case "$result" in
        GOOD)
            status="양호"
            summary="제공된 설정 사본에 디렉터리 리스팅 허용 설정이 없습니다."
            ;;
        VULNERABLE)
            status="취약"
            summary="제공된 설정 사본에서 디렉터리 리스팅 허용 설정을 확인했습니다."
            ;;
        MANUAL)
            summary="일부 설정 사본의 설정을 확인할 수 없습니다. 실행 중인 WebtoB의 설정 형식과 적용 범위을 함께 확인하세요."
            ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only WebtoB configuration inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
