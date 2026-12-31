#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-02
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 취약한 비밀번호 사용 제한
# @Description : 관리자 계정의 취약한 비밀번호 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================
set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-02"
ITEM_NAME="취약한 비밀번호 사용 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 계정의 비밀번호가 복잡도 기준에 맞게 적용되어 있는지 점검하여, 비인가자에 의한 비밀번호 유추 공격 및 관리자 권한 탈취 등을 방지하기 위함"
GUIDELINE_THREAT="관리자 계정의 비밀번호를 취약하게 설정하여 사용하는 경우, 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 비밀번호가 암호화되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우"
GUIDELINE_CRITERIA_BAD="관리자 비밀번호가 암호화되어 있지 않거나, 유추하기 쉬운 비밀번호로 설정된 경우"
GUIDELINE_REMEDIATION="복잡도 기준에 맞는 추측하기 어려운 비밀번호 설정"

source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
account_file="${1:-}"
tc_details=""
if [[ -z "$account_file" ]]; then
    tc_select_base
    base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    if [[ "$base" == /* ]]; then
        account_file="${base%/}/conf/tomcat-users.xml"
        if [[ -n "$tc_base" ]] && tc_read_server && tc_linked_users; then account_file=$tc_users; fi
    fi
fi
summary="실제 관리 애플리케이션의 Realm, 계정 파일 및 CredentialHandler를 확인하세요."
evidence=""
if [[ -n "$account_file" ]] &&
    inventory="$(web_evidence_details=1 inspect_tomcat_manager_accounts \
        --password-inventory "$account_file" 2>/dev/null)"; then
    read -r accounts missing <<< "$inventory"
    evidence="- XML 관리 계정: ${accounts}건
- 비밀번호 속성 누락 또는 빈 값: ${missing}건"
    tomcat_append_details "$inventory"
    summary="실제 적용된 CredentialHandler와 관리 계정의 비밀번호 저장 및 복잡도 정책을 확인하세요."
elif [[ -n "$account_file" ]]; then
    evidence="- XML 관리 계정: 확인 불가 (XML 판독 실패)"
else
    evidence="- 계정 파일: 미지정"
fi
if [[ -n "$account_file" ]]; then
    ciip_display_name display "$account_file"
    evidence+=$'\n'"- 계정 파일: $display"
fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
if (( $# > 1 )); then
    if handlers="$(inspect_tomcat_manager_accounts \
        --handler-inventory "${@:2}" 2>/dev/null)"; then
        read -r modern legacy unknown <<< "$handlers"
        evidence+=$'\n'"- CredentialHandler SHA-256 이상: ${modern}건
- CredentialHandler MD5·SHA-1: ${legacy}건
- CredentialHandler 기타: ${unknown}건"
    else
        evidence+=$'\n- CredentialHandler 서술자: 확인 불가 (XML 판독 실패)'
    fi
fi
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$account_file" "${@:2}"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
