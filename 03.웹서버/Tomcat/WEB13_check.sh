#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-13
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 웹 서비스 설정 파일 노출 제한
# @Description : 웹 서비스 설정 파일 노출 제한 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"


ITEM_ID="WEB-13"
ITEM_NAME="웹 서비스 설정 파일 노출 제한"
GUIDELINE_PURPOSE="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우"
GUIDELINE_REMEDIATION="DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정"

scope=incomplete
[[ "${CIIP_TOMCAT_DATA_SOURCE_ACCESS_REVIEW:-}" != RESTRICTED ]] || scope=complete
result="MANUAL"
status="수동진단"
summary="운영 DB 연결 설정의 소유권과 웹 경로 노출, 불필요한 스크립트 매핑을 확인하세요."
evidence=""
if scan="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_web_descriptors.py" datasources "$scope" "$@" 2>/dev/null)"; then
    read -r result checked findings incomplete <<< "$scan"
    evidence="서술자 ${checked}개, 접근 권한 초과 ${findings}건, 확인 필요 ${incomplete}건"
    case "$result" in
        GOOD) status="양호"; summary="검토한 DB 연결 설정에 일반 사용자 권한이 없고 웹 접근 제한을 확인했습니다." ;;
        VULNERABLE) status="취약"; summary="DB 연결 설정 파일에 그룹 또는 기타 사용자 권한이 있습니다." ;;
    esac
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only Tomcat descriptor inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
