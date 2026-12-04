#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 상
# @Title       : 웹서비스경로내불필요한파일제거
# @Description : 웹 서버 경로 내의 불필요한 백업 파일, 샘플 파일, 테스트 파일 제거 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"
source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/nginx_feature_diagnostics.sh"

ITEM_ID="WEB-07"
ITEM_NAME="웹서비스경로내불필요한파일제거"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

is_nginx_welcome_page() {
    local path="$1"
    [[ -f "$path" && -r "$path" ]] &&
        grep -Fq '<title>Welcome to nginx!</title>' "$path" &&
        grep -Fq '<h1>Welcome to nginx!</h1>' "$path"
}

diagnose() {
    local result="MANUAL" status="수동진단" evidence=""
    local summary="배포 설정 및 승인 자료를 대조해 웹 서비스 경로 목록을 지정하세요."
    local config kind root filename index candidates checked=0 default_pages=0 review=0
    local explicit=$#
    local -a roots=("$@")

    if (( ! explicit )) && config="$(scan_nginx_config document_paths)"; then
        while IFS=$'\t' read -r kind root; do
            [[ -n "$root" ]] || continue
            if [[ "$kind" == alias && "$root" == /* && "$root" != *'$'* && -f "$root" ]]; then
                checked=$((checked + 1))
                if [[ ! -L "$root" ]] && is_nginx_welcome_page "$root"; then
                    default_pages=$((default_pages + 1))
                else
                    review=$((review + 1))
                fi
            else
                roots+=("$root")
            fi
        done <<< "$config"
    fi
    for root in ${roots[@]+"${roots[@]}"}; do
        if [[ "$root" != /* || "$root" == / || "$root" =~ [[:cntrl:]] ||
              ! -d "$root" || ! -r "$root" || ! -x "$root" ]]; then
            review=$((review + 1))
            continue
        fi
        checked=$((checked + 1))
        for filename in index.html index.nginx-debian.html; do
            index="$root/$filename"
            if is_nginx_welcome_page "$index"; then
                default_pages=$((default_pages + 1))
            elif [[ -L "$index" || ( -e "$index" && ! -r "$index" ) ]]; then
                review=$((review + 1))
            fi
        done
        if ! candidates="$(find -H "$root" \( -type l -o -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.swp' -o -name '*.backup' \) -print 2>/dev/null)" ||
           [[ -n "$candidates" ]]; then
            review=$((review + 1))
        fi
    done
    evidence="조회한 경로 ${checked}개, 기본 시작 페이지 ${default_pages}개, 추가 확인 경로 ${review}개"
    if (( default_pages )); then
        result="VULNERABLE" status="취약"
        summary="웹 서비스 경로에서 Nginx 기본 시작 페이지를 확인했습니다."
    elif (( explicit && checked && ! review )); then
        result="GOOD" status="양호"
        summary="제공된 웹 서비스 경로에서 Nginx 기본 시작 페이지와 백업 파일 후보가 확인되지 않았습니다."
    elif (( checked )); then
        summary="서비스 경로 목록과 백업 파일 또는 링크 후보의 용도를 확인하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "local nginx configuration and document root files" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
