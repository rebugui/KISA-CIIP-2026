#!/bin/bash
# KISA CIIP 2026 | JEUS | WEB-13 | DB 연결 설정 파일 노출

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-13"
ITEM_NAME="웹 서비스 설정 파일 노출 제한"
GUIDELINE_PURPOSE="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우"
GUIDELINE_REMEDIATION="DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정"

# domain.xml 뒤에 적용 중인 모든 jeus-web-dd.xml을 전달합니다.
# CIIP_JEUS_APPROVED_DATA_SOURCES에 승인된 JNDI 이름(없으면 데이터 소스 ID) 목록을 지정합니다.
# 불필요한 스크립트 매핑 및 웹 경로 노출을 별도로 확인한 결과를
# CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW에 RESTRICTED 또는 EXPOSED로 지정합니다.
result="MANUAL"
status="수동진단"
summary="운영 설정과 승인 데이터 소스 및 웹 경로 접근 제한을 확인하세요."
evidence=""
if [[ $# -gt 0 ]] && scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/jeus_data_sources.py" "${CIIP_JEUS_APPROVED_DATA_SOURCES:-}" "$@" 2>/dev/null)"; then
    read -r result checked exposed excess incomplete <<< "$scan"
    evidence="서술자 ${checked}개, 설정 권한 초과 ${exposed}개, 미승인 연결 ${excess}개, 확인 필요 ${incomplete}개"
    if [[ "$result" == VULNERABLE || "${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW:-}" == EXPOSED ]]; then
        result="VULNERABLE"
        status="취약"
        summary="설정 권한 초과, 미승인 DB 연결 또는 웹 경로 노출이 확인됐습니다."
    elif [[ "$result" == GOOD && "${CIIP_JEUS_DATA_SOURCE_ACCESS_REVIEW:-}" == RESTRICTED ]]; then
        status="양호"
        summary="설정 권한과 DB 연결이 기준에 맞고 웹 접근 제한을 확인했습니다."
    else
        result="MANUAL"
    fi
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only JEUS data source configuration review" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
