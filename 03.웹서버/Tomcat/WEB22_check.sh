#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-22
# @Category    : Server
# @Platform    : Tomcat
# @Severity    : 하
# @Title       : 에러 페이지 관리
# @Description : 커스텀 에러 페이지 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ==========================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/http_evidence.sh" || exit 1
source "$SCRIPT_DIR/lib/tomcat.sh" || exit 1

ITEM_ID="WEB-22"
ITEM_NAME="에러 페이지 관리"
GUIDELINE_PURPOSE="에러 페이지에서 웹 서버 버전 및 종류, OS 정보 등 웹 서버와 관련된 불필요한 정보 및 에러 코드를 통한 기술적 취약점이 노출되는 것을 최소화하기 위함"
GUIDELINE_THREAT="에러 페이지에서 불필요한 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점 등을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함 필수 에러 코드에 대해 일원화된 에러 페이지로 관리하지 않는 경우 에러 코드를 통해 각종 정보 유추의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="웹 서비스 에러 페이지가 별도로 지정된 경우"
GUIDELINE_CRITERIA_BAD="웹 서비스 에러 페이지가 별도로 지정되지 않거나 에러 발생 시 중요 정보가 노출되는 경우"
GUIDELINE_REMEDIATION="필수 에러 코드에 대해 일원화된 에러 페이지 사용 및 에러 페이지 내 불필요 정보 노출 제한 설정"

# 리스너·가상 호스트·애플리케이션별로 실행합니다. 기본 점검 코드는 404와 500입니다.
# 실제 운영에서 필요한 코드 목록은 --required 403 404 500처럼 지정합니다.
# 승인된 오류 페이지 본문과 수집한 HTTP 응답(헤더 및 본문)을 비교합니다.
# 대상 Tomcat 웹 애플리케이션의 error-page 설정을 확인하고 --case CODE APPROVED RESPONSE를 반복합니다.
# 제품 기본 페이지가 반환되는 것으로 확인된 코드는 --default CODE RESPONSE로 지정합니다.
# 애플리케이션이 여러 개면 --required 다음에 --app 이름 --case ... 묶음을 앱마다 반복합니다.
# 이름은 appBase의 디렉터리·WAR 이름(ROOT 등)이며, 모든 앱의 증적이 있어야 양호입니다.
result="MANUAL"
status="수동진단"
summary="필수 오류 코드별 실제 응답과 승인된 공용 오류 페이지를 확인하세요."
evidence="- 오류 응답: 확인 불가"
# Sets result/status/summary/evidence from one web_error_pages scan per --app group.
review_apps() {
    local -a codes=() group=() names=() files=() owners=()
    local name scan verdict required checked bad incomplete i apps missing="" unknown=""
    local total=0 matched=0 leaked=0 open=0 reused=0 details="" display
    if [[ "$1" == --required ]]; then
        codes=(--required); shift
        while [[ "${1:-}" =~ ^[45][0-9]{2}$ ]]; do codes+=("$1"); shift; done
    fi
    while (( $# )); do
        [[ "$1" == --app && -n "${2:-}" ]] || return 1
        name="$2"; group=(); shift 2
        for i in ${names[@]+"${names[@]}"}; do [[ "$i" != "$name" ]] || return 1; done
        names+=("$name")
        while (( $# )) && [[ "$1" != --app ]]; do
            case "$1" in
                --case) (( $# >= 4 )) || return 1; i=4 ;;
                --default) (( $# >= 3 )) || return 1; i=3 ;;
                *) return 1 ;;
            esac
            group+=("${@:1:i}")
            # One captured response cannot stand for two applications.
            local response="${!i}" n
            for (( n=0; n<${#files[@]}; n++ )); do
                if [[ "${owners[n]}" != "$name" && "${files[n]}" -ef "$response" ]]; then reused=1; fi
            done
            files+=("$response"); owners+=("$name")
            shift "$i"
        done
        scan="$(web_evidence_details=1 web_error_pages ${codes[@]+"${codes[@]}"} ${group[@]+"${group[@]}"} 2>/dev/null)" || return 1
        ciip_display_name display "$name"
        details+=$'\n'"- 애플리케이션: $display"
        if [[ "$scan" == *$'\n'* ]]; then details+=$'\n'"${scan#*$'\n'}"; fi
        read -r verdict required checked bad incomplete <<< "$scan"
        total=$((total+required)); matched=$((matched+checked))
        leaked=$((leaked+bad)); open=$((open+incomplete))
    done
    evidence="- 지정한 애플리케이션: ${#names[@]}개
- 필수 오류 응답: ${total}건
- 승인 내용 일치: ${matched}건
- 기본 페이지 또는 정보 노출: ${leaked}건
- 추가 확인: ${open}건$details"
    if (( leaked )); then
        result=VULNERABLE status="취약" summary="오류 응답에 제품 기본 페이지 또는 내부 정보 노출이 확인됐습니다."
        return 0
    fi
    if ! apps="$(tomcat_deployed_apps 2>/dev/null)" || [[ -z "$apps" ]]; then
        summary="배포 애플리케이션 전체 목록을 확정할 수 없습니다. CATALINA_BASE, 가상 호스트 수, 외부 Context 설정을 확인하세요."
        return 0
    fi
    while IFS= read -r name; do
        for i in "${names[@]}"; do [[ "$i" != "$name" ]] || continue 2; done
        missing="${missing:+$missing, }$name"
    done <<< "$apps"
    for name in "${names[@]}"; do
        grep -Fxq -- "$name" <<< "$apps" || unknown="${unknown:+$unknown, }$name"
    done
    if [[ -n "$missing$unknown" ]]; then
        summary="애플리케이션별 증적과 배포 목록이 일치하지 않습니다. 증적 누락: ${missing:-없음}. 배포 목록에 없는 이름: ${unknown:-없음}."
    elif (( reused )); then
        summary="같은 응답 파일을 여러 애플리케이션에 지정했습니다. 애플리케이션별로 응답을 수집하세요."
    elif (( matched == total && !open )); then
        result=GOOD status="양호" summary="배포된 모든 애플리케이션의 필수 오류 응답에서 승인된 페이지 내용을 확인했습니다."
    fi
}
app_mode=0
for argument in "$@"; do [[ "$argument" != --app ]] || app_mode=1; done
if (( app_mode )); then
    review_apps "$@" || summary="--app 인수 형식을 확인하세요. 앱 이름은 한 번씩만 지정합니다."
else
    if scan="$(web_evidence_details=1 web_error_pages "$@" 2>/dev/null)"; then
        read -r result required checked bad incomplete <<< "$scan"
        evidence="- 필수 오류 코드: ${required}개
- 승인 내용 일치: ${checked}개
- 기본 페이지 또는 정보 노출: ${bad}건
- 추가 확인: ${incomplete}건"
        if (( ! $# )); then evidence="- 오류 응답: 확인 불가 (증적 미제출)"; fi
        tomcat_append_details "$scan"
        case "$result" in
            GOOD) status="양호"; summary="필수 오류 응답에서 승인된 페이지 내용을 확인했습니다." ;;
            VULNERABLE) status="취약"; summary="오류 응답에 제품 기본 페이지 또는 내부 정보 노출이 확인됐습니다." ;;
        esac
    fi
    if [[ "$result" == GOOD ]] && tomcat_other_targets apps; then
        result="MANUAL" status="수동진단"
        summary="확인하지 않은 다른 리스너·호스트·애플리케이션이 있을 수 있습니다. 대상별 응답을 확인하세요."
    fi
    # webapps alone misses other appBase directories and externally declared contexts.
    if [[ "$result" == GOOD && -n "${CATALINA_BASE:-${CATALINA_HOME:-}}" ]] &&
       { ! apps="$(tomcat_deployed_apps 2>/dev/null)" || [[ "$apps" == *$'\n'* ]]; }; then
        result="MANUAL" status="수동진단"
        summary="다른 애플리케이션이 배포됐을 수 있습니다. --app으로 애플리케이션별 증적을 지정하세요."
    fi
fi
# The groups of the running Tomcat can differ from those of its account.
process_groups() {
    local pid
    local -a web_source=(ps -e -ww -o pid= -o uid= -o args=)
    pid=$(ciip_web_filter awk '
        $2 == uid && $3 ~ /(^|\/)java$/ && / org[.]apache[.]catalina[.]startup[.]Bootstrap( |$)/ { print $1 }' "uid=$tc_uid" - 2>/dev/null) || pid=""
    if [[ "$pid" =~ ^[0-9]+$ && -r "/proc/$pid/status" ]]; then
        command_value awk '/^Gid:/ { print $3 } /^Groups:/ { $1=""; print; found=1 } END { exit !found }' "/proc/$pid/status" 2>/dev/null && return 0
    fi
    command_value id -G "$tc_uid" 2>/dev/null
}
# 0 when the permission bits let the account that runs Tomcat read the file $1 of the
# application $2. The administrator who runs this check can read more than that account.
page_readable() {
    local path=$1 bit=4 state owner group mode groups
    [[ -n "$tc_uid" && "$tc_uid" != 0 ]] || return 0
    groups=$(process_groups) || groups=""
    groups=" ${groups//$'\n'/ } "
    while :; do
        state=$(command_value stat -c '%u %g %a' "$path" 2>/dev/null || command_value stat -f '%u %g %Lp' "$path" 2>/dev/null) || return 1
        read -r owner group mode <<< "$state"
        [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
        if [[ "$owner" == "$tc_uid" ]]; then mode=$((8#$mode >> 6))
        elif [[ "$groups" == *" $group "* ]]; then mode=$((8#$mode >> 3))
        else mode=$((8#$mode)); fi
        (( mode & bit )) || return 1
        [[ "$path" != "$2" ]] || return 0
        path=${path%/*} bit=1
    done
}
# Without captured responses, read the error-page settings of the running instance. They
# decide only when every application answers 404 and 500 with the same clean static page.
review_error_page_settings() {
    local file facts tag line code type location dir index pattern hosts=0 roots=0 open=0 found404=0 found500=0
    local -a locations=() rows=() patterns=()
    tc_select_base
    [[ -n "$tc_base" ]] || return 0
    tc_inventory_apps
    for index in -1 "${!tc_apps[@]}"; do
        if [[ "$index" == -1 ]]; then rows=("$tc_base/conf/web.xml")
        else
            dir=${tc_apps[index]}
            if [[ "${dir##*/}" == ROOT ]]; then roots=$((roots+1)); fi
            rows=("$dir/WEB-INF/web.xml" "$dir/WEB-INF/tomcat-web.xml" "${tc_defaults[index]}/web.xml.default")
        fi
        for file in "${rows[@]}"; do
            [[ "$index" == -1 || -e "$file" || -L "$file" ]] || continue
            if ! facts=$(tomcat_facts error-pages "$file") || [[ "$facts" != ROOT$'\t'web-app$'\t'* ]]; then
                tc_unknown "$file"
                continue
            fi
            while IFS=$'\t' read -r tag line code type location; do
                if [[ "$tag" == SERVLET ]]; then patterns+=("${code#v}"); fi
                [[ "$tag" == ERRORPAGE ]] || continue
                code=${code#v} type=${type#v} location=${location#v}
                tc_note "$file:$line 오류 페이지 ${code:-${type:-기본}}: ${location:-미지정}"
                # An application may replace the shared page with one that shows more.
                if [[ "$index" != -1 ]]; then open=1; continue; fi
                if [[ -z "$location" || " ${locations[*]-} " != *" $location "* ]]; then locations+=("$location"); fi
                case "$code$type" in
                    '') found404=1 found500=1 ;;
                    404) found404=1 ;;
                    500) found500=1 ;;
                esac
            done <<< "$facts"
        done
    done
    if [[ -z "${locations[0]:-}" ]]; then
        tc_note "$tc_base/conf/web.xml 오류 페이지: 미설정"
        return 0
    fi
    # A servlet such as the JSP one may add information to a page that looks static.
    for location in "${locations[@]}"; do
        for pattern in ${patterns[@]+"${patterns[@]}"}; do
            case "$pattern" in
                '*.'*) [[ "$location" == *"${pattern#\*}" ]] || continue ;;
                */\*) [[ "$location/" == "${pattern%\*}"* ]] || continue ;;
                *) [[ "$pattern" == / || "$location" == "$pattern" ]] || continue ;;
            esac
            tc_note "오류 페이지 $location: 정적 파일이 아닐 수 있음 (서블릿 매핑 $pattern)"; open=1
        done
    done
    for dir in ${tc_apps[@]+"${tc_apps[@]}"}; do
        for location in "${locations[@]}"; do
            file=$dir$location
            if [[ ! "$location" =~ ^/[[:alnum:]._/-]+\.html?$ || "$location" == *..* || ! -e "$file" ]]; then
                tc_note "$dir 오류 페이지 파일 ${location:-미지정}: 정적 파일을 찾지 못함"; open=1
            elif [[ ! -f "$file" || -L "$file" || ! -r "$file" || ! -s "$file" ]] ||
                [[ "$(tomcat_physical_directory "${file%/*}")" != "$(tomcat_physical_directory "$dir")"* ]]; then
                tc_note "$file: 확인 불가 (빈 파일, 링크 또는 읽을 수 없는 경로)"; open=1
            elif ! page_readable "$file" "$dir"; then
                tc_note "$file: Tomcat 실행 계정(UID $tc_uid)의 읽기 권한 확인 필요"; open=1
            elif ! LC_ALL=C tr -d '\000' < "$file" | cmp -s - "$file" ||
                LC_ALL=C grep -Eiq '(JEUS|WebtoB|nginx|Apache|Tomcat|Microsoft-IIS|Java|JDK|JVM|Linux|Windows|Ubuntu)|Exception|<script|<iframe|<!--#|[0-9]+\.[0-9]+\.[0-9]+' "$file"; then
                tc_note "$file: 내용 확인 필요 (제품·버전 정보 또는 스크립트 가능성)"; open=1
            fi
        done
    done
    while IFS=$'\t' read -r tag line; do
        if [[ "$tag" == BASE ]]; then hosts=$((hosts+1)); fi
    done <<< "$tc_inventory"
    # Without a ROOT application, unknown paths get the default page of the product.
    if (( roots != hosts )); then tc_note 'ROOT 애플리케이션: 모든 Host에서 확인되지 않음'; open=1; fi
    if (( tc_dynamic )); then tc_note 'WEB-INF 라이브러리 또는 클래스: 있음 (별도 오류 페이지 미확인)'; open=1; fi
    if (( tc_running && found404 && found500 && ! open && ! tc_partial )); then
        result=GOOD status="양호"
        summary="모든 애플리케이션의 404·500 오류에 정보가 노출되지 않는 별도 페이지를 지정했습니다."
        evidence="- 오류 페이지 지정: 404, 500 (배포된 애플리케이션 ${#tc_apps[@]}개에 적용)"
    fi
}
if (( ! $# )); then
    source "$SCRIPT_DIR/lib/running_scope.sh" || exit 1
    review_error_page_settings
    evidence+=$'\n'"$tc_details"
fi
tomcat_append_xml_errors
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
