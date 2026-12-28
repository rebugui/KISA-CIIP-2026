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
    (cd -- "$1" && pwd -P)
}

diagnose() {
    local policy="${CIIP_TOMCAT_APPROVED_ROOTS:-}" path resolved allowed match
    local base="${CATALINA_BASE:-${CATALINA_HOME:-}}" inventory valid_policy=0 checked=0 violations=0 unresolved=0
    local -a roots=() approved=()
    if inventory=$(inspect_tomcat_app_bases "$base" "${CATALINA_HOME:-}" external 2>/dev/null); then
        while IFS= read -r path; do roots+=("$path"); done <<< "$inventory"
    fi
    local result="MANUAL" status="수동진단"
    local summary="가상 호스트별 실제 문서 루트와 기관의 승인 경로 목록을 확인하세요."

    if [[ -f "$policy" && -r "$policy" ]]; then
        ! type command_ran >/dev/null 2>&1 || command_ran "승인 목록 읽기: $policy"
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
            if (( ! match )); then violations=$((violations + 1)); fi
        else
            unresolved=$((unresolved + 1))
        fi
    done
    if (( violations )); then
        result="VULNERABLE" status="취약"
        summary="시스템 최상위 경로 또는 승인되지 않은 문서 루트가 확인되었습니다."
    elif (( checked && ! unresolved )); then
        result="GOOD" status="양호"
        summary="Tomcat Host에서 확인한 배포 경로가 기관 승인 목록과 일치합니다."
    fi
    local evidence="Host에서 확인한 배포 경로 ${checked}개, 기준 위반 ${violations}개, 확인 필요 ${unresolved}개"
    if (( checked )); then
        evidence+=" 점검 범위: server.xml 등에서 확인한 배포 경로가 승인 목록에 있는지만 점검했으며 경로 안의 애플리케이션 필요 여부는 점검하지 않았습니다. 배포 경로에서 확인한 애플리케이션: $(tomcat_app_names ${roots[@]+"${roots[@]}"})"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "$evidence" \
        "$(command_report 'CATALINA_BASE 확인 불가 또는 server.xml 판독 불가')" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
