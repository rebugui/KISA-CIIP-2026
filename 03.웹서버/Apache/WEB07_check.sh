#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Web Server
# @Platform    : Apache
# @Severity    : 중
# @Title       : 웹 서비스 경로 내 불필요한 파일 제거
# @Description : 웹 서버 디렉터리 내의 불필요한 백업 파일, 샘플 파일, 테스트 파일 제거 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

is_default_page() {
    local index="$1" template
    [[ -f "$index" && ! -L "$index" && -r "$index" ]] || return 1
    for template in /usr/share/apache2/default-site/index.html /usr/share/httpd/noindex/index.html; do
        if [[ -f "$template" && -r "$template" ]] && command_exec cmp -s "$index" "$template"; then return 0; fi
    done
    { command_exec grep -Fq '<title>It works! Apache httpd</title>' "$index" &&
        command_exec grep -Fq '<p>It works!</p>' "$index"; } ||
        [[ "$(index_text "$index")" == '<html><body><h1>Itworks!</h1></body></html>' ]]
}

index_filter() { tr -d ' \t\r\n' < "$1"; }

index_text() {
    ciip_web_output "tr -d ' \\t\\r\\n' < $(command_quote "$1")" index_filter "$1"
}

apache_collect roots
result=MANUAL evidence="$ap_details"
checked=0 default_pages=0 found=0 failed=0 manuals=$'\n'
aliases=$'\n'"$(apache_paths alias)"$'\n'
manual_urls=$'\n'"$(apache_paths manual)"$'\n'

add_manual() {
    [[ "$manuals" != *$'\n'"$1"$'\n'* ]] || return 0
    manuals+="$1"$'\n'
    found=$((found+1))
    evidence+=$'\n'"- 매뉴얼 디렉터리: $1${2:-}"
}

while IFS= read -r root; do
    [[ -n "$root" ]] || continue
    if [[ "$root" != /* || "$root" == / || ! -d "$root" || ! -r "$root" || ! -x "$root" ]]; then
        if [[ -f "$root" ]]; then evidence+=$'\n'"- 파일 별칭: $root"
        else evidence+=$'\n'"- 조회하지 못한 경로: $root"; failed=$((failed+1)); fi
        continue
    fi
    checked=$((checked+1))
    if is_default_page "$root/index.html"; then
        default_pages=$((default_pages+1))
        evidence+=$'\n'"- 기본 시작 페이지: $root/index.html"
    fi
    if [[ -d "$root/manual" ]]; then add_manual "$root/manual"; fi
    if [[ "${root##*/}" == manual && "$aliases" == *$'\n'"$root"$'\n'* ]]; then add_manual "$root"
    elif [[ "$manual_urls" == *$'\n'"$root"$'\n'* ]]; then add_manual "$root" " (별칭 주소 manual)"; fi
    if ! candidates="$(command_exec find -H "$root" \( -type l -o \( -type f \( \
        -name '*.bak' -o -name '*.backup' -o -name '*.old' -o -name '*.orig' -o \
        -name '*.save' -o -name '*~' -o -name '*.swp' -o -name '*.tmp' -o \
        -name '*.temp' -o -name '*.sql' -o -name '*sample*' -o -name '*example*' -o \
        -name '*test*' -o -name '*install*' -o -name '*setup*' -o -name '*readme*' -o \
        -name '*.log' -o -name '*.dump' \) \) \) -print 2>/dev/null)"; then
        failed=$((failed+1))
        evidence+=$'\n'"- 일부를 읽지 못한 경로: $root"
    fi
    while IFS= read -r candidate; do
        [[ -n "$candidate" ]] || continue
        found=$((found+1))
        evidence+=$'\n'"- 확인할 파일: $candidate"
    done <<< "$candidates"
done <<< "$(apache_paths root; apache_paths alias)"
# The guide also removes the manual of the installation, which no URL may show.
while IFS= read -r root; do
    [[ "$root" == /* && "$root" != / ]] || continue
    if [[ -d "$root/manual" ]]; then add_manual "$root/manual" " (설치 폴더)"
    elif [[ -d "$root" && ! -x "$root" ]]; then
        failed=$((failed+1))
        evidence+=$'\n'"- 조회하지 못한 경로: $root/manual"
    fi
done <<< "${ap_root:-}"$'\n'"$(apache_paths install)"
evidence+="
- 조회한 경로: ${checked}개
- 기본 시작 페이지: ${default_pages}개
- 확인할 파일과 디렉터리: ${found}개"
if (( default_pages )); then
    result=VULNERABLE
    summary="서비스 중인 문서 루트에 Apache 기본 시작 페이지가 있습니다."
elif (( checked && ! found && ! failed && ap_complete )); then
    result=GOOD
    summary="서비스 중인 모든 경로에서 기본 시작 페이지, 매뉴얼, 백업·예제 파일 이름을 찾지 못했습니다."
elif (( ! ap_complete || failed || ! checked )); then
    summary="서비스 경로의 일부 또는 전체를 자동 수집하지 못했습니다. 실제 문서 루트에 기본 파일, 매뉴얼, 백업·예제 파일이 있는지 확인하세요."
else
    summary="표시된 파일과 디렉터리가 업무에 필요한지 확인하고 불필요하면 제거하세요."
fi
apache_save
