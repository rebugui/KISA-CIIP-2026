#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-02
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 취약한비밀번호사용제한
# @Description : 관리자 계정의 취약한 비밀번호 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

# 필수 라이브러리 로드
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"

ITEM_ID="WEB-02"
ITEM_NAME="취약한비밀번호사용제한"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 계정의 비밀번호가 복잡 도 기준에 맞게 적용되어 있는지 점검하여, 비인가자에 의한 비밀번호 유추 공격 및 관리자 권한 탈취 등을 방지하기 위함"
GUIDELINE_THREAT="관리자 계정의 비밀번호를 취약하게 설정하여 사용하는 경우, 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 비밀번호가 암호화되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우"
GUIDELINE_CRITERIA_BAD="관리자 비밀번호가 암호화되어 있지 않거나, 유추하기 쉬운 비밀번호로 설정된 경우"
GUIDELINE_REMEDIATION="복잡 도 기준에 맞는 추측하기 어려운 비밀번호 설정"

base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
account_file="${1:-}"
if [[ -z "$account_file" && "$base" == /* ]]; then
    account_file="${base%/}/conf/tomcat-users.xml"
fi
summary="실제 관리 애플리케이션의 Realm, 계정 파일 및 CredentialHandler를 확인하세요."
evidence=""
if [[ -n "$account_file" ]] &&
    inventory="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_manager_accounts.py" \
        --password-inventory "$account_file" 2>/dev/null)"; then
    read -r accounts missing <<< "$inventory"
    evidence="XML 관리 계정 ${accounts}건, 비밀번호 속성 누락 또는 빈 값 ${missing}건"
    summary="실제 적용된 CredentialHandler와 관리 계정의 비밀번호 저장 및 복잡도 정책을 확인하세요."
fi
if (( $# > 1 )); then
    if handlers="$(PYTHONDONTWRITEBYTECODE=1 python3 "${LIB_DIR}/tomcat_manager_accounts.py" \
        --handler-inventory "${@:2}" 2>/dev/null)"; then
        read -r modern legacy unknown <<< "$handlers"
        evidence+=" CredentialHandler 선언 중 SHA-256 이상 ${modern}건, MD5·SHA-1 ${legacy}건, 기타 ${unknown}건"
    else
        evidence+=" CredentialHandler 서술자 확인 실패"
    fi
fi
save_dual_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
    "read-only Tomcat management account inventory" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
