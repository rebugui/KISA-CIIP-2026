#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-03
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 상
# @Title       : 비밀번호 파일 권한 관리
# @Description : 비밀번호 파일에 대해 적절한 접근 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start

ITEM_ID="WEB-03"
ITEM_NAME="비밀번호 파일 권한 관리"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 파일의 접근 권한을 적절하게 설정하여 비인가자가 비밀번호 파일에 무단 접근 및 유출 등을 방지하기 위함"
GUIDELINE_THREAT="비밀번호 파일의 권한을 적절하게 설정하지 않은 경우, 비인가자에게 비밀번호 정보가 노출될 수 있고 웹 서버에 접속하는 등의 침해 사고가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="비밀번호 파일에 권한이 600 이하로 설정된 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 파일에 권한이 600 초과로 설정된 경우"
GUIDELINE_REMEDIATION="비밀번호 파일 권한 600 이하로 설정"

diagnose() {
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" candidate file="" mode evidence=""
    local result="MANUAL" status="수동진단"
    local summary="대상 인스턴스의 CATALINA_BASE와 tomcat-users.xml 권한을 확인하세요."
    local -a candidates
    if [[ "$base" == /* ]]; then
        candidates=("${base%/}/conf/tomcat-users.xml")
    else
        candidates=(/etc/tomcat*/tomcat-users.xml /var/lib/tomcat*/conf/tomcat-users.xml
                    /usr/share/tomcat*/conf/tomcat-users.xml /usr/local/tomcat/conf/tomcat-users.xml)
    fi
    local others=0
    for candidate in "${candidates[@]}"; do
        [[ -f "$candidate" ]] || continue
        if [[ -z "$file" ]]; then file="$candidate"
        elif [[ ! "$candidate" -ef "$file" ]]; then others=1
        fi
    done
    if [[ -z "$file" ]]; then evidence="- 계정 파일: tomcat-users.xml을 찾지 못함"
    else evidence="- 계정 파일: $file
- tomcat-users.xml 권한: 확인 불가 (권한 조회 실패)"; fi
    if [[ -n "$file" ]] &&
        mode="$(command_exec stat -L -c '%a' "$file" 2>/dev/null || command_exec stat -L -f '%OLp' "$file" 2>/dev/null)" &&
        [[ "$mode" =~ ^[0-7]{1,4}$ ]]; then
        evidence="- 계정 파일: $file
- tomcat-users.xml 권한: $mode"
        if (( (8#$mode & 07177) != 0 )); then
            result="VULNERABLE"
            status="취약"
            summary="tomcat-users.xml에 소유자 읽기·쓰기 이외의 권한이 있습니다."
        else
            result="GOOD"
            status="양호"
            summary="선택한 tomcat-users.xml의 권한은 소유자 읽기·쓰기 이내입니다."
        fi
    fi
    if [[ "$result" == GOOD ]] && (( others )); then
        evidence+=$'\n- 확인 범위: 여러 인스턴스 중 첫 번째 파일'
        result="MANUAL" status="수동진단"
        summary="tomcat-users.xml이 여러 인스턴스에 있습니다. CATALINA_BASE를 지정해 인스턴스별로 점검하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
