#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-01
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : Default 관리자 계정 명 변경
# @Description : 웹서비스 설치 시 기본적으로 설정된 관리자 계정의 변경 후 사용 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-01"
ITEM_NAME="Default 관리자 계정 명 변경"
SEVERITY="상"

GUIDELINE_PURPOSE="기본 관리자 계정 명과 같은 알려진 계정 명을 유추하기 어려운 계정 명으로 변경 후 사용하여 공격자에 의한 추측 공격 및 무단 접근 등을 방지하고 보안을 강화하기 위함"
GUIDELINE_THREAT="기본 관리자 계정 명을 변경하지 않고 사용할 경우, 공격자에 의한 계정 및 비밀번호 추측 공격이 가능하고, 이를 통해 불법적인 접근, 데이터 유출, 시스템 장애 등의 보안 사고가 발생할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 페이지를 사용하지 않거나, 계정 명이 기본 계정 명으로 설정되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="계정 명이 기본 계정 명으로 설정되어 있거나, 추측하기 쉬운 문자 조합으로 이루어진 계정 명을 사용하는 경우"
GUIDELINE_REMEDIATION="기본 관리자 계정 명을 추측하기 어려운 계정 명으로 설정"

source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
tc_select_base
tc_inventory_apps
base=$tc_base
account_file="${1:-}"
if [[ -z "$account_file" && "$base" == /* ]]; then
    account_file="${base%/}/conf/tomcat-users.xml"
fi

result="MANUAL"
status="수동진단"
summary="실제 관리 애플리케이션의 Realm과 계정 파일을 확인하세요."
evidence=""
if (( $# <= 1 )) && [[ -n "$account_file" ]] &&
    findings="$(inspect_tomcat_manager_accounts "$account_file" 2>/dev/null)"; then
    evidence="- 계정 파일: $account_file
- 기본 이름을 사용하는 XML 관리 역할 선언 후보: ${findings}건"
    if (( findings )); then
        if candidates="$(inspect_tomcat_manager_accounts --candidate-inventory "$account_file" 2>/dev/null)"; then
            while IFS= read -r candidate; do
                [[ -z "$candidate" ]] || evidence+=$'\n'"- 관리 역할 선언 후보: $candidate"
            done <<< "$candidates"
        fi
        summary="선택한 XML에 기본 이름의 관리 역할 선언 후보가 있습니다. 이 파일과 활성 Realm·실제 관리 앱의 연결은 수집하지 않았습니다. 명시한 파일 경로도 활성 인증 증거는 아니므로 사용 여부를 대조하세요."
    else
        summary="제공된 계정 파일 밖의 관리 Realm과 배포된 관리자 앱을 확인하세요. 현재 XML에서는 기본 관리 계정명을 찾지 못했습니다."
    fi
    evidence+=$'\n- 확인 범위: 선택한 XML 파일 (활성 Realm과의 연결 미확인)'
elif [[ -z "$account_file" ]]; then
    evidence="- 계정 파일: 미지정"
elif (( $# > 1 )); then
    evidence="- 계정 파일: 확인 불가 (여러 파일 지정)"
else
    evidence="- 계정 파일: $account_file
- 관리 역할 선언: 확인 불가 (XML 판독 실패)"
fi

if (( ! tc_partial && ! tc_manager && ! tc_dynamic && $# == 0 )); then
    result=GOOD status=양호
    summary="확인한 모든 Host와 외부 Context에 Tomcat 관리 앱이 없습니다."
    evidence+=$'\n- manager 및 host-manager 배포: 없음'
fi
evidence+=$'\n'"$tc_details"
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
