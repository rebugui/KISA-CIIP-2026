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
tomcat_append_xml_errors
save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
    "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
    "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
verify_result_saved "$ITEM_ID"
