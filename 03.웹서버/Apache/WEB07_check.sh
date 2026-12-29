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

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/apache.sh" || exit 1
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1


ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"

GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"


# Accept a single literal DocumentRoot in the exact VirtualHost reported by Apache.
# Includes, nested sections and macros can change the effective root.
vhost_document_root() {
    command_exec awk -v start="$2" '
        NR < start {next}
        NR == start {if (tolower($0) !~ /^[[:blank:]]*<virtualhost[[:blank:]]/) exit 1; next}
        /^[[:blank:]]*(#|$)/ {next}
        tolower($0) ~ /^[[:blank:]]*<\/virtualhost>[[:blank:]]*$/ {
            if (count == 1 && !uncertain) print root
            exit
        }
        /^[[:blank:]]*</ || /\\$/ || tolower($1) ~ /^(include(optional)?|use)$/ {uncertain=1}
        tolower($1) == "documentroot" {
            sub(/^[[:blank:]]*[^[:blank:]]+[[:blank:]]+/, "")
            sub(/[[:blank:]]+$/, "")
            if ($0 ~ /^"\/[^"$\\]*"$/) root=substr($0, 2, length($0)-2)
            else if ($0 ~ /^\/[^[:space:]"$\\]*$/) root=$0
            else uncertain=1
            count++
        }
    ' "$1"
}

inspect_roots() {
    local executable inventory line path number root main_config config="${CIIP_APACHE_CONFIG:-}"
    local location='\((/[^[:cntrl:]]+):([0-9]+)\)$'
    local -a options=(-t)
    executable="$(apache_inspection_executable)" || return 1
    if [[ -n "$config" ]]; then
        [[ "$config" == /* && -r "$config" && -f "$config" ]] || return 1
        options+=(-f "$config")
    fi
    inventory="$(command_exec LC_ALL=C "$executable" "${options[@]}" -D DUMP_VHOSTS 2>/dev/null)" || return 1
    [[ "${inventory%%$'\n'*}" == 'VirtualHost configuration:' ]] || return 1
    if [[ "$inventory" == 'VirtualHost configuration:' ]]; then
        main_config="$(apache_main_document_root "$executable" "${options[@]}" -D DUMP_RUN_CFG 2>/dev/null)" || return 1
        sed -n 's/^Main DocumentRoot: "\(\/[^"]*\)"$/\1/p' <<< "$main_config"
        return
    fi
    while IFS= read -r line; do
        [[ "$line" =~ $location ]] || continue
        path="${BASH_REMATCH[1]}"
        number="${BASH_REMATCH[2]}"
        [[ -f "$path" && -r "$path" ]] || continue
        root="$(vhost_document_root "$path" "$number")" || continue
        [[ -z "$root" ]] || printf '%s\n' "$root"
    done <<< "$inventory"
}

apache_is_running() {
    local comm name
    if command -v pgrep >/dev/null; then
        command_exec pgrep -x apache2 >/dev/null || command_exec pgrep -x httpd >/dev/null
        return
    fi
    command_processes
    for comm in /proc/[0-9]*/comm; do
        [[ -r "$comm" ]] || continue
        IFS= read -r name < "$comm" || continue
        [[ "$name" != apache2 && "$name" != httpd ]] || return 0
    done
    return 1
}

apache_index_filter() {
    tr -d ' \t\r\n' < "$1"
}

apache_index_text() {
    ciip_web_output "tr -d ' \t\r\n' < $(command_quote "$1")" apache_index_filter "$1"
}

diagnose() {
    local missing=""
    if ! command -v pgrep >/dev/null; then missing="- pgrep: 명령 없음"; fi
    local roots="" root index candidates count=0 default_pages=0 review=0
    local template=/usr/share/apache2/default-site/index.html
    local result=MANUAL status=수동진단 summary="실제 서비스 경로와 발견된 파일 후보의 업무 필요성을 확인하세요."
    if apache_is_running; then
        if ! apache_inspection_executable >/dev/null; then missing+="${missing:+$'\n'}- Apache 설정 조회 도구: 명령 없음"; fi
        roots="$(inspect_roots | LC_ALL=C sort -u)" || roots=""
    fi
    while IFS= read -r root; do
        [[ "$root" == /* && "$root" != / && -d "$root" && -r "$root" && -x "$root" ]] || continue
        count=$((count+1))
        index="$root/index.html"
        if [[ -f "$index" && ! -L "$index" && -r "$index" ]]; then
            if { [[ -r "$template" ]] && command_exec grep -Fq '<title>Apache2 Debian Default Page: It works</title>' "$template" &&
                command_exec cmp -s "$index" "$template"; } ||
                { command_exec grep -Fq '<title>It works! Apache httpd</title>' "$index" && command_exec grep -Fq '<p>It works!</p>' "$index"; } ||
                [[ "$(apache_index_text "$index")" == '<html><body><h1>Itworks!</h1></body></html>' ]]; then
                default_pages=$((default_pages+1))
            fi
        fi
        if ! candidates="$(command_exec find -H "$root" \( -type l -o \( -type f \( \
            -name '*.bak' -o -name '*.backup' -o -name '*.old' -o -name '*.orig' -o \
            -name '*.save' -o -name '*~' -o -name '*.swp' -o -name '*.tmp' -o \
            -name '*.temp' -o -name '*.sql' -o -name '*sample*' -o -name '*example*' -o \
            -name '*test*' -o -name '*install*' -o -name '*setup*' -o -name '*readme*' -o \
            -name '*.log' -o -name '*.dump' \) \) \) -print -quit 2>/dev/null)" || [[ -n "$candidates" ]]; then
            review=$((review+1))
        fi
    done <<< "$roots"
    if (( default_pages )); then
        result=VULNERABLE
        status=취약
        summary="Apache가 보고한 서비스 문서 루트에서 기본 시작 페이지를 확인했습니다."
    fi
    local evidence="- 조회한 경로: ${count}개
- 기본 시작 페이지: ${default_pages}개
- 추가 확인 경로: ${review}개"
    [[ -z "$missing" ]] || evidence+=$'\n'"$missing"
    if (( ! count )); then evidence+=$'\n- 확인 범위: 서비스 문서 루트 확인 불가'; fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "$evidence" "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
diagnose
