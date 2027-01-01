#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 중
# @Title       : 웹 서비스 경로 내 불필요한 파일 제거
# @Description : 배포 애플리케이션 경로의 기본 매뉴얼과 예제 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

# 스크립트 디렉토리 설정
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1
source "$SCRIPT_DIR/lib/web_log_permissions.sh" || exit 1
source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1

# 파일명은 인수로 전달하고, 한 파일에서 확인한 표식만 서로 조합한다.
default_content_exists() {
    local path="$1/$2" rows row custom=0 unknown=0 shipped=0 unread=0 marks=0
    if [[ ! -e "$path" ]]; then
        ciip_web_absent "$path" && return 1
        return 2
    fi
    [[ ! -L "$path" && -d "$path" && -r "$path" && -x "$path" ]] || return 2
    tomcat_record_entries "$path" || unknown=1
    # 링크·특수 파일은 열지 않는다. 읽기 실패가 있어도 다른 문서의 판독을 계속한다.
    if ! rows="$(command_exec LC_ALL=C find "$path" ! -type d -exec "$BASH" -c '
        parser=$1; shift
        printf -v newline "\\n"
        pages=()
        for file do
            if [[ -L "$file" || ! -f "$file" || ! -r "$file" ]]; then
                printf "unknown %s\n" "${file//$newline/\\n}"
            else
                case "$file" in
                    *.css|*.js|*.png|*.gif|*.jpg|*.svg|*.ico) continue ;;
                    *) pages+=("$file") ;;
                esac
            fi
        done
        if (( ${#pages[@]} )); then exec awk "$parser" "${pages[@]}"; fi
    ' inspect '
        function identify(file,    rc,line,title,example,link,custom,product) {
            if (tolower(file) !~ /[.](html?|jsp)$|\/web-inf\/web[.]xml$/) return "unknown"
            while ((rc = (getline line < file)) > 0) {
                line=tolower(line)
                if (line ~ /<display-name>[[:space:]]*(servlet and jsp examples|tomcat documentation)[[:space:]]*<\/display-name>/ ||
                    line ~ /<title[^>]*>[[:space:]]*apache tomcat( examples| documentation| [0-9][^<]* - documentation index)[[:space:]]*<\/title>/) {
                    close(file)
                    return "default"
                }
                if (line ~ /<title[^>]*>[[:space:]]*apache tomcat [0-9][^<]* - [^<]+<\/title>/) title=1
                if (line ~ /<h[1-6][^>]*>[[:space:]]*apache tomcat [0-9]/) product=1
                if (line ~ /<(title|h[1-6])[^>]*>[[:space:]]*(servlet|jsp|websocket) examples[[:space:]]*</) example=1
                if (line ~ /href[[:space:]]*=[^>]*(servlet\/helloworldexample|jsp2\/|websocket\/echo)/) link=1
                if (line ~ /<(title|display-name)[^>]*>[[:space:]]*[^<[:space:]][^<]*<\/(title|display-name)>/) custom=1
            }
            close(file)
            if ((title && product) || (example && link)) return "default"
            if (rc < 0 || product || title || example || link || !custom) return "unknown"
            return "custom"
        }
        BEGIN {
            for (i=1; i<ARGC; i++) {
                state=identify(ARGV[i])
                name=ARGV[i]; gsub(/\n/, "\\\\n", name)
                print state, name
            }
            exit
        }
    ' '{}' + 2>/dev/null)"; then unknown=1; fi
    while IFS= read -r row; do
        case "$row" in
            "default "*)
                shipped=1 marks=$((marks+1))
                (( marks > 20 )) || details+=$'\n'"- 배포본 표식: ${row#* }" ;;
            "custom "*) custom=1 ;;
            "unknown "*)
                unknown=1 unread=$((unread+1))
                (( unread > 20 )) || details+=$'\n'"- 콘텐츠 확인 불가: ${row#* }" ;;
            *) unknown=1 ;;
        esac
    done <<< "$rows"
    if (( marks > 20 )); then details+=$'\n'"- 배포본 표식이 있는 파일: ${marks}개 (앞 20개만 표시, 전체는 원본 출력)"; fi
    if (( unread > 20 )); then details+=$'\n'"- 콘텐츠 확인 불가 파일: ${unread}개 (앞 20개만 표시, 전체는 원본 출력)"; fi
    (( shipped )) && return 0
    (( custom && ! unknown )) && return 3
    return 2
}

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"
GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

# Debian/Ubuntu postinst copies default_root to ROOT. A title alone is not proof.
inspect_package_page() {
    local page="$1/ROOT/index.html" template="$home-root/default_root/index.html" digest="" rc=0
    local reason="파일을 읽을 수 없음"
    # Tomcat follows a linked page or ROOT folder, so the linked text is compared. A broken link serves nothing,
    # but a target below a folder that cannot be entered is unread, not missing.
    if [[ ! -e "$page" ]]; then
        if [[ ! -L "$page" && ! -L "$1/ROOT" ]] || ciip_web_absent "$page"; then return 0; fi
    fi
    if [[ -f "$page" && -r "$page" ]]; then
        case "${home##*/}" in
            tomcat9|tomcat10|tomcat11)
                if [[ -f "$template" && -r "$template" && ! -L "$template" ]] &&
                   command_exec cmp -s -- "$template" "$page"; then
                    found=$((found + 1))
                    details+=$'\n'"- $2: $display/ROOT/index.html (원본: $template)"
                    return 0
                fi ;;
        esac
        command_exec LC_ALL=C grep -Eiq 'This is the default Tomcat home page|/var/lib/tomcat(9|10|11)/webapps/ROOT/index.html' "$page" >/dev/null || rc=$?
        if (( rc == 1 )); then return 0; fi
        if (( rc == 0 )); then reason="배포판 안내 문구가 있으나 원본과 일치하지 않음"; fi
        # Exact debian/default_root/index.html from tomcat9 9.0.43, 10.1.55, 11.0.22.
        if (( rc == 0 )) && digest=$(command_exec sha256sum -- "$page" 2>/dev/null); then
            case "${digest%% *}" in
                d7b1da7d2e19c12265b2e488d5ab5606260bfb494b2561e241ddbf79f9bff450|\
                1e4c07ff2ee5031334d7b20d8246d459713e9305f50c3ee358d8c0b9a024cb0e|\
                b2239d4e8c19fd03dda4284f34d2290a252a802be6552f6f84573dcbf33027bc)
                    found=$((found + 1))
                    details+=$'\n'"- $2: $display/ROOT/index.html (배포판 원본과 SHA-256 일치)"
                    return 0 ;;
            esac
        fi
    fi
    incomplete=$((incomplete + 1))
    details+=$'\n'"- 패키지 시작 페이지 비교 불가: $display/ROOT/index.html ($reason)"
}

# 배포본과 같은 시작 페이지를 찾는다. display, shipped_root, found, incomplete, details는 호출한 함수의 변수다.
inspect_root_page() {
    local folder="$1" page="$1/ROOT/index.jsp"
    inspect_package_page "$1" "$2"
    if [[ -f "$shipped_root" && -f "$page" && ! -L "$shipped_root" && ! -L "$page" ]] &&
        command_exec cmp -s -- "$shipped_root" "$page"; then
        found=$((found + 1))
        details+=$'\n'"- $2: $display/ROOT/index.jsp"
    elif [[ ( -e "$page" || -L "$page" ) &&
            ( -L "$page" || -L "$shipped_root" || ! -f "$shipped_root" || ! -r "$shipped_root" || ! -r "$page" ) ]]; then
        # Without the shipped copy the default welcome page cannot be ruled out.
        incomplete=$((incomplete + 1))
        details+=$'\n'"- 시작 페이지 비교 불가: $display/ROOT/index.jsp"
    elif [[ -d "$folder/ROOT" && ! -x "$folder/ROOT" ]] ||
        [[ ( -e "$folder/ROOT/RELEASE-NOTES.txt" ) && ( ! -f "$shipped_root" || ! -r "$page" || ! -r "$shipped_root" ) ]]; then
        incomplete=$((incomplete + 1))
        details+=$'\n'"- 시작 페이지 확인 불가: $display/ROOT"
    fi
}

inspect_app_bases() {
    local given="${CATALINA_BASE:-${CATALINA_HOME:-}}" home="${CATALINA_HOME:-}" known=0
    local app_bases app_base path found=0 incomplete=0
    local details="" display requested
    local result="MANUAL" status="수동진단" evidence="- 기본 콘텐츠: 확인 불가 (CATALINA_HOME 또는 catalina.sh 확인 필요)"
    local summary="Tomcat Host의 배포 경로와 기본 샘플 및 매뉴얼을 확인하세요."

    # Content of another installation says nothing about the instance that is running.
    tc_select_base
    local catalina_base="$given"
    if (( tc_running && ! tc_ambiguous )); then
        catalina_base=$tc_base home=$tc_home known=1
        if [[ -n "$given" && ! "$given" -ef "$tc_base" ]]; then
            tc_note "환경변수로 지정한 경로: $given (실행 중인 Tomcat과 달라 점검하지 않음)"
        fi
    fi
    local install_apps="${home%/}/webapps" deployed_install=0
    local marker="$home/bin/catalina.sh"
    local shipped_root="$home/webapps.dist/ROOT/index.jsp"
    app_bases="$(inspect_tomcat_app_bases "$catalina_base" "$home" content 2>/dev/null)" ||
        app_bases=UNRESOLVED
    if (( known )) || [[ -n "$home" && -f "$marker" && -x "$marker" ]]; then
        while IFS= read -r app_base; do
            if [[ "$app_base" == DEFAULT_CONTEXT/* ]]; then
                path="${app_base#*/}"
                ciip_display_name display "$home/webapps.dist/$path"
                if default_content_exists "$home/webapps.dist" "$path"; then
                    found=$((found + 1))
                    details+=$'\n'"- Context 기본 콘텐츠: $display"
                elif [[ $? == 3 ]]; then
                    details+=$'\n'"- Context 별도 콘텐츠: $display"
                else
                    incomplete=$((incomplete + 1))
                    details+=$'\n'"- Context 기본 콘텐츠 확인 불가: $display"
                fi
                continue
            fi
            if [[ "$app_base" == DEFAULT_CONTEXT ]]; then
                found=$((found + 1))
                details+=$'\n- Context: webapps.dist 기본 콘텐츠와 일치'
                continue
            fi
            requested="$app_base"
            if [[ "$app_base" != /* ]] ||
                ! app_base="$(web_log_directory "$app_base")" || [[ "$app_base" == / ]]; then
                incomplete=$((incomplete + 1))
                ciip_display_name display "$requested"
                if [[ "$display" == UNRESOLVED ]]; then display="Host 또는 Context 판독 실패"; fi
                details+=$'\n'"- 배포 경로: 확인 불가 (${display:-미지정})"
                continue
            fi
            if [[ -n "$home" && "$app_base" -ef "$install_apps" ]]; then deployed_install=1; fi
            ciip_display_name display "$app_base"
            details+=$'\n'"- 배포 경로: $display"
            for path in docs examples docs.war examples.war; do
                if default_content_exists "$app_base" "$path"; then
                    found=$((found + 1))
                    details+=$'\n'"- 기본 콘텐츠 (${path%.war}): $display/$path"
                elif [[ $? == 3 ]]; then
                    details+=$'\n'"- 별도 콘텐츠: $display/$path"
                elif ciip_web_absent "$app_base/$path"; then
                    if [[ -L "$app_base/$path" ]]; then details+=$'\n'"- 대상 없는 링크: $display/$path"; fi
                else
                    incomplete=$((incomplete + 1))
                    details+=$'\n'"- 기본 콘텐츠 확인 불가: $display/$path"
                fi
            done
            inspect_root_page "$app_base" "기본 시작 페이지"
        done <<< "$app_bases"
        # 설치할 때 생긴 샘플과 매뉴얼은 배포하지 않아도 기본 파일이다.
        if [[ -n "$home" && "$deployed_install" == 0 ]]; then
            ciip_display_name display "$install_apps"
            if [[ -L "$install_apps" ]] && ciip_web_absent "$install_apps"; then
                details+=$'\n'"- 대상 없는 링크: $display"
            elif [[ ! -x "$home" || ( ( -e "$install_apps" || -L "$install_apps" ) &&
                  ( ! -d "$install_apps" || ! -r "$install_apps" || ! -x "$install_apps" ) ) ]]; then
                incomplete=$((incomplete + 1))
                details+=$'\n'"- 설치 경로 확인 불가: $display"
            elif [[ -d "$install_apps" ]]; then
                for path in docs examples docs.war examples.war; do
                    if default_content_exists "$install_apps" "$path"; then
                        found=$((found + 1))
                        details+=$'\n'"- 설치 폴더 기본 콘텐츠: $display/$path"
                    elif [[ $? == 3 ]]; then
                        details+=$'\n'"- 별도 콘텐츠: $display/$path"
                    elif ciip_web_absent "$install_apps/$path"; then
                        if [[ -L "$install_apps/$path" ]]; then details+=$'\n'"- 대상 없는 링크: $display/$path"; fi
                    else
                        incomplete=$((incomplete + 1))
                        details+=$'\n'"- 설치 폴더 기본 콘텐츠 확인 불가: $display/$path"
                    fi
                done
                inspect_root_page "$install_apps" "설치 폴더 기본 시작 페이지"
            fi
        fi
        for path in docs examples; do
            if [[ -d "$install_apps/$path" && -r "$install_apps/$path" && -x "$install_apps/$path" ]]; then
                ciip_display_name display "$install_apps/$path"
                details+=$'\n'"- 참고 $display 바로 아래: $(command_exec find -H "$install_apps/$path" -mindepth 1 -maxdepth 1 -print 2>/dev/null | sed 's#.*/##' | sort | awk 'NR<=20 {printf "%s ", $0} END {if (NR>20) printf "(총 %d개, 앞 20개만 표시, 나머지 생략)", NR}')"
            fi
            if [[ -d "$home/webapps.dist/$path" ]]; then
                ciip_display_name display "$home/webapps.dist/$path"
                details+=$'\n'"- 참고 배포하지 않은 원본 보관 폴더: $display"
            fi
        done
        evidence="- 기본 콘텐츠: ${found}건
- 추가 확인: ${incomplete}건$details"
        if (( incomplete && ! found )); then
            evidence="- 기본 콘텐츠: 확인 불가
- 추가 확인: ${incomplete}건$details"
        fi
        if (( found )); then
            result="VULNERABLE" status="취약"
            summary="Tomcat 배포 경로 또는 설치 폴더에 기본 샘플이나 매뉴얼이 남아 있습니다."
        elif (( ! incomplete )); then
            result="GOOD" status="양호"
            summary="점검한 Tomcat 배포 경로와 설치 폴더에서 기본 샘플 또는 매뉴얼을 찾지 못했습니다."
        fi
        if tc_other_installation "$result"; then result="MANUAL" status="수동진단"; fi
    fi
    evidence+=$'\n'"$tc_details"
    tomcat_save_xml_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" \
        "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

inspect_app_bases
