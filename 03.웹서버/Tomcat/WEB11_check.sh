#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-11
# @Category    : Web Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 웹 서비스 경로 설정
# @Description : 웹 서비스 경로 설정 적절성 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1

ITEM_ID="WEB-11"
ITEM_NAME="웹 서비스 경로 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함"
GUIDELINE_THREAT="웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우"
GUIDELINE_CRITERIA_BAD="웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우"
GUIDELINE_REMEDIATION="웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정"

resolve_root() {
    [[ "$1" == /* && "$1" != *'$'* && ! "$1" =~ [[:cntrl:]] && -d "$1" ]] || return 1
    (web_log_directory "$1")
}

diagnose() {
    tc_select_base
    tc_inventory_apps
    local policy="${CIIP_TOMCAT_APPROVED_ROOTS:-}" path resolved allowed match
    local base="$tc_base" inventory valid_policy=0 checked=0 violations=0 unresolved=0
    local -a roots=() approved=()
    if inventory=$(inspect_tomcat_app_bases "$base" "${CATALINA_HOME:-}" external 2>/dev/null); then
        while IFS= read -r path; do roots+=("$path"); done <<< "$inventory"
    fi
    local result="MANUAL" status="수동진단"
    local summary="가상 호스트별 실제 문서 루트와 기관의 승인 경로 목록을 확인하세요."

    if [[ -f "$policy" && -r "$policy" ]]; then
        command_read "$policy"
        valid_policy=1
        while IFS= read -r path || [[ -n "$path" ]]; do
            path="${path%$'\r'}"
            if resolved="$(resolve_root "$path")"; then
                approved+=("$resolved")
            else
                valid_policy=0
            fi
        done < "$policy"
    fi
    for path in ${roots[@]+"${roots[@]}"}; do
        if ! resolved="$(resolve_root "$path")"; then
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        tc_note "확인한 배포 경로: $resolved"
        case "$resolved" in
            /)
                violations=$((violations + 1))
                continue
                ;;
        esac
        if (( valid_policy && ${#approved[@]} )); then
            match=0
            for allowed in "${approved[@]}"; do
                if [[ "$resolved" == "$allowed" ]]; then match=1; break; fi
            done
            if (( ! match )); then
                violations=$((violations + 1))
                tc_note "미승인 경로: $resolved"
            fi
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if (( tc_default_root )); then
        tc_note "제품 기본 웹 루트 사용: $base/webapps/ROOT"
        violations=$((violations + 1))
    fi
    if (( tc_partial )); then unresolved=$((unresolved + 1)); fi
    if (( violations )); then
        result="VULNERABLE" status="취약"
        summary="기본 웹 루트, 시스템 최상위 경로 또는 승인되지 않은 문서 루트가 확인되었습니다."
    elif (( checked && ! unresolved )); then
        result="GOOD" status="양호"
        summary="Tomcat Host에서 확인한 배포 경로가 기관 승인 목록과 일치합니다."
    fi
    local evidence="- Host에서 확인한 배포 경로: ${checked}개
- 기준 위반: ${violations}개
- 추가 확인: ${unresolved}개"
    if (( ! checked && ! violations )); then evidence="- 배포 경로: 확인 불가"; fi
    if [[ -n "$CIIP_COMMAND_LOG" && -s "$CIIP_COMMAND_LOG.xml-error" ]]; then
        evidence+=$'\n'"- XML 사전 검사: 확인 불가 ($(< "$CIIP_COMMAND_LOG.xml-error"))"
    fi
    evidence+=$'\n'"$tc_details"
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
