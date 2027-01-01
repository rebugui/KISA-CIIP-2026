#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-08
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 하
# @Title       : 웹 서비스 파일 업로드 및 다운로드 용량 제한
# @Description : 웹 서비스 파일 업로드 및 다운로드 용량 제한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

ITEM_ID="WEB-08"
ITEM_NAME="웹 서비스 파일 업로드 및 다운로드 용량 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

diagnose() {
    local download="${CIIP_NGINX_DOWNLOAD_LIMIT:-UNKNOWN}" value shown_limit
    local result="MANUAL" status="수동진단" evidence=""
    local summary="각 경로에 적용되는 업로드 크기와 다운로드 용량 제한을 확인하세요."
    local limited=0 unlimited=0 unknown=0

    for value in "$@"; do
        if [[ "$value" == DEFAULT || "$value" == DISABLED || "$value" =~ ^0*[1-9][0-9]{0,8}[kKmMgG]?$ ]]; then
            limited=$((limited + 1))
        elif [[ "$value" =~ ^0+[kKmMgG]?$ ]]; then
            unlimited=$((unlimited + 1))
        else
            unknown=$((unknown + 1))
        fi
    done

    evidence="- 담당자 입력 업로드 제한·비활성: ${limited}건
- 담당자 입력 업로드 미제한: ${unlimited}건
- 담당자 입력 기타 값: ${unknown}건"
    for value in "$@"; do
        ciip_display_name shown_limit "$value"
        evidence+=$'\n'"- 업로드 제한 담당자 입력: ${shown_limit:-빈 값}"
    done
    case "$download" in
        LIMITED) evidence+=$'\n- 다운로드에 대한 담당자 입력: LIMITED (제한)' ;;
        DISABLED) evidence+=$'\n- 다운로드에 대한 담당자 입력: DISABLED (비활성)' ;;
        UNLIMITED) evidence+=$'\n- 다운로드에 대한 담당자 입력: UNLIMITED (미제한)' ;;
        *)
            if [[ -n "${CIIP_NGINX_DOWNLOAD_LIMIT+x}" ]]; then
                ciip_display_name shown_limit "$CIIP_NGINX_DOWNLOAD_LIMIT"
                evidence+=$'\n'"- 다운로드에 대한 담당자 입력: ${shown_limit:-빈 값} (확인 불가)"
            fi ;;
    esac
    nginx_collect client_max_body_size || :
    evidence+=$'\n'"$ng_details"
    if (( ng_complete )); then evidence+=$'\n'"- 설정상 미제한: $ng_bad건"; fi
    if [[ "$ng_result" == VULNERABLE ]]; then
        result=VULNERABLE
        status="취약"
        summary="업로드 요청 본문 크기를 제한하지 않는 구역이 있습니다."
    else
        summary="업로드 제한의 적정성과 별도 다운로드 제한을 확인하세요."
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_config Nginx
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
