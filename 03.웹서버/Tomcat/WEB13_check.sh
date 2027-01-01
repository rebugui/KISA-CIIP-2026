#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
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
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-13"
ITEM_NAME="웹 서비스 설정 파일 노출 제한"
GUIDELINE_PURPOSE="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우"
GUIDELINE_CRITERIA_BAD="일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우"
GUIDELINE_REMEDIATION="DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정"

scope=incomplete

result="MANUAL"
status="수동진단"
summary="운영 DB 연결 설정의 소유권과 웹 경로 노출, 불필요한 스크립트 매핑을 확인하세요."
evidence="- DB 연결 파일 권한: 확인 불가"
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
tc_details=""
if (( $# == 0 )); then
    tc_select_base
    tc_inventory_apps
    set -- ${tc_contexts[@]+"${tc_contexts[@]}"}
fi

# Any account can read the file only when every directory above it lets others pass.
others_can_read() {
    local path mode
    path=$(tomcat_physical_directory "$(dirname -- "$1")") || return 1
    mode=$(command_value stat -c %a -- "$1" 2>/dev/null || command_value stat -f %Lp "$1" 2>/dev/null) || return 1
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] && (( 8#$mode & 4 )) || return 1
    while :; do
        mode=$(command_value stat -c %a -- "$path" 2>/dev/null || command_value stat -f %Lp "$path" 2>/dev/null) || return 1
        [[ "$mode" =~ ^[0-7]{1,4}$ ]] && (( 8#$mode & 1 )) || return 1
        [[ "$path" != / ]] || return 0
        path=$(dirname -- "$path")
    done
}
if scan="$(web_evidence_details=1 inspect_tomcat_web_descriptors datasources "$scope" "$@" 2>/dev/null)"; then
    read -r _ checked findings incomplete <<< "$scan"
    tomcat_descriptor_evidence "$scan" "접근 권한 초과" 건
    if (( findings )); then
        summary="DB 연결 파일의 그룹·기타 권한이 확인되었습니다. 실제 접근 가능한 계정, 상위 경로 ACL 및 웹 노출 경로를 확인하세요."
    fi
    for file in "$@"; do
        facts=$(tomcat_facts datasources "$file" 2>/dev/null) || continue
        [[ "$facts" =~ $'\nDBRES\t'[1-9] ]] && others_can_read "$file" || continue
        result=VULNERABLE status="취약"
        summary="DB 연결 정보가 있는 설정 파일을 일반 사용자가 읽을 수 있습니다."
        ciip_display_name display "$file"
        evidence+=$'\n'"- 일반 사용자가 읽을 수 있는 DB 연결 파일: $display"
    done
fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi
tomcat_append_xml_errors
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
