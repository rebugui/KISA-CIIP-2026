#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-01
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : Default관리자계정명변경
# @Description : 웹서비스 설치 시 기본적으로 설정된 관리자 계정의 변경 후 사용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-01"
ITEM_NAME="Default관리자계정명변경"
SEVERITY="상"

GUIDELINE_PURPOSE="기본 관리자 계정 명과 같은 알려진 계정 명을 유추하기 어려운 계정 명으로 변경 후 사용하여 공격자에 의한 추측 공격 및 무단 접근 등을 방지하고 보안을 강화하기 위함"
GUIDELINE_THREAT="기본 관리자 계정 명을 변경하지 않고 사용할 경우, 공격자에 의한 계정 및 비밀번호 추측 공격이 가능하고, 이를 통해 불법적인 접근, 데이터 유출, 시스템 장애 등의 보안 사고가 발생할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 페이지를 사용하지 않거나, 계정 명이 기본 계정 명으로 설정되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="계정 명이 기본 계정 명으로 설정되어 있거나, 추측하기 쉬운 문자 조합으로 이루어진 계정 명을 사용하는 경우"
GUIDELINE_REMEDIATION="기본 관리자 계정 명을 추측하기 어려운 계정 명으로 설정"

base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
account_file="${1:-}"
if [[ -z "$account_file" && "$base" == /* ]]; then
    account_file="${base%/}/conf/tomcat-users.xml"
fi

result="MANUAL"
status="수동진단"
summary="실제 관리 애플리케이션의 Realm과 계정 파일을 확인하세요."
evidence=""
if (( $# <= 1 )) && [[ -n "$account_file" ]] &&
    findings="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_manager_accounts.py" "$account_file" 2>/dev/null)"; then
    evidence="기본 이름을 사용하는 관리 계정 ${findings}건"
    if (( findings )); then
        result="VULNERABLE"
        status="취약"
        summary="Tomcat 관리 역할에 기본 계정명이 지정되어 있습니다."
    elif [[ "${CIIP_TOMCAT_MANAGER_SCOPE:-}" == complete ]]; then
        result="GOOD"
        status="양호"
        summary="확인한 전체 XML 관리 계정에서 기본 계정명 사용이 발견되지 않았습니다."
    fi
fi

save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "read-only Tomcat management account inventory" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
