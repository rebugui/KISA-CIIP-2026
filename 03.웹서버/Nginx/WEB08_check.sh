#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-08
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 웹서비스파일업로드및다운로드용량제한
# @Description : 웹 서비스 파일 업로드 및 다운로드 용량 제한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/nginx_feature_diagnostics.sh"

ITEM_ID="WEB-08"
ITEM_NAME="웹서비스파일업로드및다운로드용량제한"
SEVERITY="하"

GUIDELINE_PURPOSE="기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함"
GUIDELINE_THREAT="웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="파일 업로드 및 다운로드 용량을 제한한 경우"
GUIDELINE_CRITERIA_BAD="파일 업로드 및 다운로드 용량을 제한하지 않은 경우"
GUIDELINE_REMEDIATION="파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정"

diagnose() {
    local download="${CIIP_NGINX_DOWNLOAD_LIMIT:-UNKNOWN}" value counts configured_limit configured_unlimited
    local result="MANUAL" status="수동진단" evidence=""
    local summary="각 경로에 적용되는 업로드 크기와 다운로드 용량 제한을 확인하세요."
    local limited=0 unlimited=0 unknown=0

    case "$download" in
        LIMITED|DISABLED|UNLIMITED) ;;
        *) download="UNKNOWN" ;;
    esac
    for value in "$@"; do
        if [[ "$value" == DEFAULT || "$value" == DISABLED || "$value" =~ ^0*[1-9][0-9]{0,8}[kKmMgG]?$ ]]; then
            limited=$((limited + 1))
        elif [[ "$value" =~ ^0+[kKmMgG]?$ ]]; then
            unlimited=$((unlimited + 1))
        else
            unknown=$((unknown + 1))
        fi
    done

    if (( $# )); then
        evidence="확인한 업로드 제한·비활성 ${limited}건, 미제한 ${unlimited}건, 확인 필요 ${unknown}건 / 다운로드 ${download}"
    elif counts="$(scan_nginx_config client_max_body_size)"; then
        read -r configured_limit configured_unlimited <<< "$counts"
        evidence="설정 파일의 업로드 제한 ${configured_limit}건, 미제한 ${configured_unlimited}건 / Nginx 기본값 1m / 다운로드 ${download}"
        summary="검출한 용량 설정을 각 업로드 경로의 실제 적용 값과 대조하고 다운로드 한도를 확인하세요."
    fi
    if (( unlimited )) || [[ "$download" == UNLIMITED ]]; then
        result="VULNERABLE" status="취약"
        summary="업로드 또는 다운로드에 용량 제한이 없는 경로를 확인했습니다."
    elif (( limited && ! unknown )) && [[ "$download" == LIMITED || "$download" == DISABLED ]]; then
        result="GOOD" status="양호"
        summary="검토한 업로드와 다운로드 경로에 용량 제한이 적용되거나 해당 기능이 비활성화되어 있습니다."
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "nginx -T and reviewed effective transfer limit evidence" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
