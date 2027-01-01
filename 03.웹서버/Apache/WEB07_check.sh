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
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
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

# 0: 배포 매뉴얼, 1: 식별 불가, 2: 다른 문서. 폴더 이름은 탐색에만 사용한다.
is_apache_manual() {
    local dir page seen custom=0 unknown=0
    # 본문의 링크 문구는 다른 문서에도 있으므로 제목 태그만 본다.
    local marker='<(title|h[1-6])[^>]*>[[:space:]]*(Apache HTTP Server( Version)? [0-9.]+ Documentation|Documentation - Apache HTTP Server( Version)? [0-9.]+)|<title[^>]*>[^<]+ - Apache HTTP Server Version [0-9.]+[[:space:]]*</title>'
    for dir in "$1" "$1/mod" "$1/howto"; do
        [[ -e "$dir" || -L "$dir" ]] || continue
        if [[ ! -d "$dir" || ! -r "$dir" || ! -x "$dir" ]]; then unknown=1; continue; fi
        seen=0
        for page in "$dir"/index.html "$dir"/index.html.*; do
            [[ -e "$page" || -L "$page" ]] || continue
            seen=1
            if [[ ! -f "$page" || ! -r "$page" ]]; then unknown=1; continue; fi
            if command_exec grep -Eiq "$marker" "$page"; then
                evidence+=$'\n'"- Apache 매뉴얼 표식: $page"
                return 0
            elif [[ $? != 1 ]]; then unknown=1
            elif command_exec grep -Eiq '<title[^>]*>[[:space:]]*[^<[:space:]][^<]*</title>' "$page"; then
                if command_exec grep -Fiq 'Apache HTTP Server' "$page" || [[ $? != 1 ]]; then
                    unknown=1
                else
                    custom=1
                fi
            else unknown=1; fi
        done
        if [[ "$dir" != "$1" && "$seen" == 0 ]]; then unknown=1; fi
    done
    (( custom && ! unknown )) && return 2
    return 1
}

apache_collect roots
result=MANUAL evidence="$ap_details"
checked=0 default_pages=0 default_manuals=0 found=0 failed=0 manuals=$'\n'
aliases=$'\n'"$(apache_paths alias)"$'\n'
manual_urls=$'\n'"$(apache_paths manual)"$'\n'

add_manual() {
    [[ "$manuals" != *$'\n'"$1"$'\n'* ]] || return 0
    manuals+="$1"$'\n'
    if is_apache_manual "$1"; then
        default_manuals=$((default_manuals+1))
        evidence+=$'\n'"- 매뉴얼 디렉터리: $1${2:-}"
    elif [[ $? == 2 ]]; then
        evidence+=$'\n'"- 별도 문서 디렉터리: $1${2:-}"
    else
        found=$((found+1))
        evidence+=$'\n'"- 매뉴얼 이름의 디렉터리 (Apache 매뉴얼인지 확인 필요): $1${2:-}"
    fi
}

default_page_paths=$'\n'
add_default_page() {
    [[ "$default_page_paths" != *$'\n'"$1"$'\n'* ]] || return 0
    if [[ -f "$1" && ! -L "$1" && ! -r "$1" ]]; then
        failed=$((failed+1))
        note_once "- 조회하지 못한 경로: $1"
    elif is_default_page "$1"; then
        default_page_paths+="$1"$'\n'
        default_pages=$((default_pages+1))
        evidence+=$'\n'"- 기본 시작 페이지: $1${2:-}"
    fi
}

# DirectoryIndex로 이름을 바꾼 기본 페이지도 확인한다. 본문을 원본 출력에 남기므로 HTML만 읽는다.
index_names=index.html$'\n'"$(apache_paths index | grep -Ei '[.]s?html?$' | grep -vx 'index[.]html' || true)"

# The built-in, configured and package paths can be the same folder. Show each line once.
note_once() {
    [[ "$evidence"$'\n' == *$'\n'"$1"$'\n'* ]] || evidence+=$'\n'"$1"
}

while IFS= read -r root; do
    [[ -n "$root" ]] || continue
    if [[ "$root" != /* || "$root" == / || ! -d "$root" || ! -r "$root" || ! -x "$root" ]]; then
        if [[ -f "$root" ]]; then
            evidence+=$'\n'"- 파일 별칭: $root"
            if [[ -L "$root" ]]; then
                found=$((found+1))
                evidence+=$'\n'"- 확인할 파일: $root (링크)"
            else add_default_page "$root"; fi
        else note_once "- 조회하지 못한 경로: $root"; failed=$((failed+1)); fi
        continue
    fi
    checked=$((checked+1))
    while IFS= read -r page; do
        [[ -n "$page" ]] || continue
        add_default_page "$root/${page#/}"
    done <<< "$index_names"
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
# 문서 루트를 옮긴 뒤 설치 폴더에 남은 기본 페이지와 매뉴얼을 확인한다.
check_install_root() {
    if ciip_web_absent "$1"; then return 0; fi
    if [[ ! -d "$1" || ! -r "$1" || ! -x "$1" ]]; then
        failed=$((failed+1))
        note_once "- 조회하지 못한 경로: $1"
        return 0
    fi
    if [[ -L "$1/index.html" && "$evidence" != *$'\n'"- 확인할 파일: $1/index.html"* ]] && ! ciip_web_absent "$1/index.html"; then
        found=$((found+1))
        evidence+=$'\n'"- 확인할 파일: $1/index.html (설치 폴더, 링크)"
    fi
    add_default_page "$1/index.html" " (설치 폴더)"
    if [[ -d "$1/manual" ]]; then add_manual "$1/manual" " (설치 폴더)"
    elif ! ciip_web_absent "$1/manual"; then
        failed=$((failed+1))
        note_once "- 조회하지 못한 경로: $1/manual"
    fi
}
# The guide also removes the manual of the installation, which no URL may show.
while IFS= read -r root; do
    [[ "$root" == /* && "$root" != / ]] || continue
    if [[ -d "$root/manual" ]]; then add_manual "$root/manual" " (설치 폴더)"
    elif ! ciip_web_absent "$root/manual"; then
        failed=$((failed+1))
        note_once "- 조회하지 못한 경로: $root/manual"
    else
        note_once "- 매뉴얼 없음: $root/manual"
    fi
    check_install_root "$root/htdocs"
done <<< "${ap_root:-}"$'\n'"$(apache_paths install)"
check_install_root /var/www/html
# 배포판 패키지로 설치한 매뉴얼도 별칭과 관계없이 확인한다.
# 패키지 변경 기록만 있는 디렉터리는 매뉴얼이 아니다.
root=/usr/share/doc/apache2-doc
for page in "$root"/index.html "$root"/index.html.* "$root"/mod "$root"/howto; do
    if [[ -e "$page" || -L "$page" ]]; then
        add_manual "$root" " (패키지)"
        break
    fi
done
for root in /usr/share/httpd/manual /usr/share/doc/apache2-doc/manual; do
    if [[ -d "$root" ]]; then add_manual "$root" " (패키지)"
    elif ! ciip_web_absent "$root"; then
        failed=$((failed+1))
        note_once "- 조회하지 못한 경로: $root"
    else note_once "- 매뉴얼 없음: $root"; fi
done
evidence+="
- 조회한 서비스 경로: ${checked}개
- 기본 시작 페이지: ${default_pages}개
- Apache 매뉴얼: ${default_manuals}개
- 확인할 파일과 디렉터리: ${found}개"
if (( ! ap_complete || failed || ! checked )); then
    evidence+=$'\n- 확인 범위: 위 집계는 확인한 경로에 한함. 미조회 경로의 기본 파일은 확인 불가'
fi
if (( default_pages )); then
    result=VULNERABLE
    summary="서비스 경로 또는 설치 폴더에 Apache 기본 시작 페이지가 남아 있습니다."
elif (( default_manuals )); then
    result=VULNERABLE
    summary="설치할 때 생긴 Apache 매뉴얼이 남아 있습니다. 웹 주소로 열리지 않아도 제거하세요."
elif (( checked && ! found && ! failed && ap_complete )); then
    result=GOOD
    summary="서비스 중인 모든 경로와 설치 폴더에서 기본 시작 페이지, 매뉴얼, 백업·예제 파일 이름을 찾지 못했습니다."
elif (( ! ap_complete || failed || ! checked )); then
    summary="서비스 경로의 일부 또는 전체를 자동 수집하지 못했습니다. 실제 문서 루트에 기본 파일, 매뉴얼, 백업·예제 파일이 있는지 확인하세요."
else
    summary="표시된 파일과 디렉터리가 업무에 필요한지 확인하고 불필요하면 제거하세요."
fi
apache_save
