#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Web Server
# @Platform    : Nginx
# @Severity    : 중
# @Title       : 웹 서비스 경로 내 불필요한 파일 제거
# @Description : 웹 서버 경로 내의 불필요한 백업 파일, 샘플 파일, 테스트 파일 제거 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/nginx.sh" || exit 1

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

# A filesystem reader may follow a link that the active nginx worker cannot serve.
path_has_symlink() {
    local path="$1"
    while [[ "$path" == /* && "$path" != / ]]; do
        path="${path%/}"
        [[ ! -L "$path" ]] || return 0
        path="${path%/*}"
    done
    return 1
}

is_nginx_welcome_page() {
    local path="$1"
    if [[ ! -e "$path" ]]; then
        ciip_web_absent "$path" && return 1
        return 2
    fi
    [[ -f "$path" && -r "$path" ]] || return 2
    if command_exec grep -Fq '<title>Welcome to nginx!</title>' "$path"; then
        command_exec grep -Fq '<h1>Welcome to nginx!</h1>' "$path"
    elif [[ $? != 1 ]]; then
        return 2
    elif command_exec grep -Eiq '<title>[[:space:]]*Test Page for the (Nginx )?HTTP Server( on [^<]+)?[[:space:]]*</title>' "$path"; then
        command_exec grep -Eiq 'powered by nginx|nginx test page|proper operation of the (nginx )?HTTP server' "$path"
    else
        return $?
    fi
}

# Repeated slashes name the same file.
squeeze_slashes() {
    page="$1"
    while [[ "$page" == *//* ]]; do page="${page%%//*}/${page#*//}"; done
}

# One file can be reached through several roots and aliases. Count it once.
count_page() {
    local page
    squeeze_slashes "$1"
    [[ "$pages" != *$'\n'"$page"$'\n'* ]] || return 0
    pages+="$page"$'\n'
    default_pages=$((default_pages + 1))
}

diagnose() {
    local result="MANUAL" status="수동진단" evidence=""
    local summary="배포 설정 및 승인 자료를 대조해 웹 서비스 경로 목록을 지정하세요."
    local page pages=$'\n' details="" kind root filename index candidates checked=0 default_pages=0 review=0
    local shown_root
    local names=$'\nindex.html\nindex.nginx-debian.html\n'
    local -a roots=()

    if nginx_collect document_paths; then
        if [[ -z "$ng_prefix" && "$ng_build_ok" == 1 ]]; then ng_prefix=/usr/local/nginx; fi
        [[ "$ng_result" == GOOD ]] || review=1
        while IFS=$'\t' read -r kind root; do
            [[ -n "$root" ]] || continue
            if [[ "$kind" == index ]]; then
                # index로 이름을 바꾼 기본 페이지도 확인한다.
                filename="${root#/}"
                if [[ -n "$filename" && "$filename" != *'$'* && "$names" != *$'\n'"$filename"$'\n'* ]]; then names+="$filename"$'\n'; fi
                continue
            fi
            if [[ "$kind" == unresolved ]]; then review=$((review + 1)); continue; fi
            if [[ "$root" != /* && "$root" != *'$'* && "$ng_prefix" == /* ]]; then
                root="${ng_prefix%/}/$root"
            fi
            if [[ "$root" != /* || "$root" == / || "$root" == *'$'* ||
                  "$root" =~ [[:cntrl:]] ]]; then
                ciip_display_name shown_root "$root"
                details+=$'\n'"- 경로 확인 불가: $shown_root"
                review=$((review + 1))
                continue
            elif path_has_symlink "$root"; then
                details+=$'\n'"- 링크가 포함된 경로: $root"
                review=$((review + 1))
                continue
            fi
            if [[ "$kind" == alias && -f "$root" ]]; then
                checked=$((checked + 1))
                details+=$'\n'"- 파일 별칭: $root"
                if is_nginx_welcome_page "$root"; then
                    count_page "$root"
                else
                    review=$((review + 1))
                fi
            else
                squeeze_slashes "$root"
                [[ "$page" == / ]] || page="${page%/}"
                roots+=("$page")
            fi
        done <<< "$ng_records"
    fi
    for root in ${roots[@]+"${roots[@]}"}; do
        if [[ ! -d "$root" || ! -r "$root" || ! -x "$root" ]]; then
            review=$((review + 1))
            continue
        fi
        checked=$((checked + 1))
        while IFS= read -r filename; do
            [[ -n "$filename" ]] || continue
            index="${root%/}/$filename"
            if [[ ! -L "$index" ]] && is_nginx_welcome_page "$index"; then
                [[ "$details"$'\n' != *$'\n'"- 기본 시작 페이지: $index"$'\n'* ]] || continue
                details+=$'\n'"- 기본 시작 페이지: $index"
                count_page "$index"
            elif [[ $? != 1 || -L "$index" ]]; then
                review=$((review + 1))
            fi
        done <<< "$names"
        if ! candidates="$(command_exec find "$root" \( -type l -o -name '*.bak' -o -name '*.old' -o -name '*.orig' -o -name '*.swp' -o -name '*.backup' \) -print 2>/dev/null)"; then
            details+=$'\n'"- 검색 실패: $root"
            review=$((review + 1))
        elif [[ -n "$candidates" ]]; then
            if [[ "$details" != *$'\n'"- 백업·링크 후보 ($root):"$'\n'* ]]; then
                details+=$'\n'"- 백업·링크 후보 ($root):"$'\n'"$candidates"
            fi
            review=$((review + 1))
        fi
    done
    # 설치할 때 생긴 시작 페이지는 웹 주소로 열리지 않아도 기본 파일이다. 내용을 바꾼 페이지는 제외한다.
    if [[ "$ng_prefix" != /* || "$ng_build_ok" != 1 ]]; then
        details+=$'\n- 설치 폴더 확인 불가 (nginx -V)'
        review=$((review + 1))
    fi
    if [[ "$ng_prefix" == /* ]]; then
        squeeze_slashes "$ng_prefix"
        ng_prefix="$page"
        for filename in index.html index.nginx-debian.html; do
            index="${ng_prefix%/}/html/$filename"
            if [[ -d "${ng_prefix%/}/html" && ! -x "${ng_prefix%/}/html" ]] || [[ -e "$index" && ! -r "$index" ]]; then
                details+=$'\n'"- 설치 폴더 시작 페이지 확인 불가: $index"
                review=$((review + 1))
            elif is_nginx_welcome_page "$index"; then
                [[ "$details"$'\n' != *$'\n'"- 기본 시작 페이지: $index"$'\n'* ]] || continue
                details+=$'\n'"- 기본 시작 페이지: $index (설치 폴더)"
                count_page "$index"
            elif [[ $? != 1 ]]; then
                details+=$'\n'"- 설치 폴더 시작 페이지 확인 불가: $index"
                review=$((review + 1))
            elif [[ -e "$index" ]]; then
                details+=$'\n'"- 설치 폴더 시작 페이지: $index (기본 페이지 아님)"
            elif [[ -L "$index" ]]; then
                details+=$'\n'"- 설치 폴더 시작 페이지: $index (대상 없는 링크)"
            elif [[ "$filename" == index.html ]]; then
                details+=$'\n'"- 설치 폴더 시작 페이지: $index (없음)"
            fi
        done
    fi
    evidence="$ng_details$details"
    if (( ng_complete )); then evidence+="
- 조회한 경로: ${checked}개
- 기본 시작 페이지: ${default_pages}개
- 추가 확인 경로: ${review}개"; fi
    if ! command -v nginx >/dev/null; then
        [[ "$evidence" == *'- nginx: 명령 없음'* ]] || evidence+=$'\n- nginx: 명령 없음'
    elif (( ! checked && ! review )); then evidence+=$'\n- 서비스 경로: 확인 불가'; fi
    if (( $# )); then evidence+=$'\n'"- 제출한 경로: $#건"; fi
    evidence+=$'\n- 확인 범위: nginx -T의 서비스 경로와 설치 폴더의 html'
    if (( default_pages )); then
        result="VULNERABLE" status="취약"
        summary="웹 서비스 경로 또는 설치 폴더에 Nginx 기본 시작 페이지가 남아 있습니다."
    elif (( checked && !review )); then
        result=GOOD status="양호"
        summary="전체 서비스 경로에서 기본 시작 페이지, 백업 및 링크 후보를 찾지 못했습니다."
    elif (( checked || review )); then
        summary="설치 폴더와 서비스 경로의 확인 불가 항목, 백업 파일과 링크 후보를 검토하세요. 링크 대상은 Nginx 작업자의 권한, disable_symlinks 설정 및 실제 응답으로 확인하세요."
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose "$@"
