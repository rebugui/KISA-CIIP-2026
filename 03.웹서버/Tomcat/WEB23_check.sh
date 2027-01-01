#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-23
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : LDAP 알고리즘 적절하게 구성
# @Description : LDAP 인증 알고리즘 적절한 구성 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/deployment_scope.sh" || exit 1

ITEM_ID="WEB-23"
ITEM_NAME="LDAP 알고리즘 적절하게 구성"
SEVERITY="중"

GUIDELINE_PURPOSE="LDAP 연결 시 안전한 비밀번호 다이제스트 알고리즘을 사용하여 비밀번호 평문 전송 시 발생할 수 있는 스니핑 등의 공격에 대비하기 위함"
GUIDELINE_THREAT="취약한 다이제스트 알고리즘을 사용하는 경우 공격자의 스니핑, 무차별 공격 등을 통해 인증 정보가 노출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="LDAP 연결 인증 시 안전한 비밀번호 다이제스트 알고리즘을 사용하는 경우"
GUIDELINE_CRITERIA_BAD="LDAP 연결 인증 시 안전한 비밀번호 다이제스트 알고리즘을 사용하지 않는 경우"
GUIDELINE_REMEDIATION="LDAP 연결 인증 시 SHA-256 이상의 알고리즘을 사용하도록 설정"

scope=partial
tc_details=""
if (( $# == 0 )); then
    base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
    if [[ -n "$base" ]]; then
        # The base of the running instance comes before the environment.
        source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
        tc_select_base
        base="${CATALINA_BASE:-${CATALINA_HOME:-}}"
        shopt -s nullglob
        set -- "$base/conf/server.xml" "$base/conf/context.xml" \
            "$base"/conf/*/*/*.xml "$base"/webapps/*/META-INF/context.xml
    fi
fi

if tomcat_scope_matches context "$@" 2>/dev/null && [[ -z "${tc_other:-}" ]]; then scope=complete; fi
result="MANUAL"
status="수동진단"
summary="활성 서버 및 애플리케이션의 Realm 설정 범위를 확인하세요."
evidence="- LDAP Realm: 확인 불가"
if scan="$(web_evidence_details=1 inspect_tomcat_web_descriptors ldap "$scope" "$@" 2>/dev/null)"; then
    read -r result checked realms incomplete <<< "$scan"
    tomcat_descriptor_evidence "$scan" "LDAP Realm" 건 개
    if [[ "$result" == GOOD ]]; then
        status="양호"
        summary="제공된 전체 배포 서술자에서 Tomcat JNDIRealm이 확인되지 않았습니다."
    elif [[ "$result" == VULNERABLE ]]; then
        status="취약"
        summary="JNDIRealm의 비밀번호 비교 다이제스트가 SHA-256 미만(MD5 또는 SHA-1)입니다."
    elif (( realms )); then
        summary="LDAP Realm이 구성되어 있습니다. 실제 인증 방식과 LDAP 서버의 기본 다이제스트 정책, 기존 계정에 적용된 알고리즘을 확인하세요."
    fi
fi
if [[ -n "$tc_details" ]] && tc_other_installation "$result"; then result="MANUAL" status="수동진단"; fi
if [[ -n "$tc_details" ]]; then evidence+=$'\n'"$tc_details"; fi

tomcat_append_xml_errors
if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
    web_notes wn_tomcat "$@"
fi
tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" \
    "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" \
    "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
