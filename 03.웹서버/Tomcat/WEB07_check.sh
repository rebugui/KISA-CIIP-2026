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

default_content_exists() (
    local path="$1" relative="$2" component
    local -a components entries
    IFS=/ read -r -a components <<< "$relative"
    for component in "${components[@]}"; do
        [[ -x "$path" ]] || return 2
        path="$path/$component"
        [[ ! -L "$path" ]] || return 2
        [[ -e "$path" ]] || return 1
        if [[ "$relative" == *.war && "$path" == */"$relative" && -f "$path" ]]; then
            [[ -r "$path" ]] && return 0
            return 2
        fi
        [[ -d "$path" ]] || return 2
    done
    [[ -r "$path" && -x "$path" ]] || return 2
    shopt -s dotglob nullglob
    tomcat_record_entries "$path"
    entries=("$path"/*)
    if (( ${#entries[@]} )); then
        return 0
    fi
    return 2
)

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
SEVERITY="중"
GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

inspect_app_bases() {
    local given="${CATALINA_BASE:-${CATALINA_HOME:-}}" home="${CATALINA_HOME:-}" known=0
    local app_bases app_base path deployed_root found=0 incomplete=0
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
    app_bases="$(inspect_tomcat_app_bases "$catalina_base" "$home" 2>/dev/null)" ||
        app_bases=UNRESOLVED
    if (( known )) || [[ -n "$home" && -f "$marker" && -x "$marker" ]]; then
        while IFS= read -r app_base; do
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
                elif [[ $? == 2 ]]; then
                    incomplete=$((incomplete + 1))
                    details+=$'\n'"- 기본 콘텐츠 확인 불가: $display/$path"
                fi
            done
            deployed_root="$app_base/ROOT/index.jsp"
            if [[ -f "$shipped_root" && -f "$deployed_root" && ! -L "$shipped_root" && ! -L "$deployed_root" ]] &&
                command_exec cmp -s -- "$shipped_root" "$deployed_root"; then
                found=$((found + 1))
                details+=$'\n'"- 기본 시작 페이지: $display/ROOT/index.jsp"
            elif [[ ( -e "$deployed_root" || -L "$deployed_root" ) &&
                    ( -L "$deployed_root" || -L "$shipped_root" || ! -f "$shipped_root" || ! -r "$shipped_root" || ! -r "$deployed_root" ) ]]; then
                # Without the shipped copy the default welcome page cannot be ruled out.
                incomplete=$((incomplete + 1))
                details+=$'\n'"- 시작 페이지 비교 불가: $display/ROOT/index.jsp"
            elif [[ -d "$app_base/ROOT" && ! -x "$app_base/ROOT" ]] ||
                [[ ( -e "$app_base/ROOT/RELEASE-NOTES.txt" ) && ( ! -f "$shipped_root" || ! -r "$deployed_root" || ! -r "$shipped_root" ) ]]; then
                incomplete=$((incomplete + 1))
                details+=$'\n'"- 시작 페이지 확인 불가: $display/ROOT"
            fi
        done <<< "$app_bases"
        # Installation files outside every Host need review, not a deployment verdict.
        if [[ -n "$home" && "$deployed_install" == 0 ]]; then
            ciip_display_name display "$install_apps"
            if [[ ! -x "$home" || ( ( -e "$install_apps" || -L "$install_apps" ) &&
                  ( ! -d "$install_apps" || ! -r "$install_apps" || ! -x "$install_apps" ) ) ]]; then
                incomplete=$((incomplete + 1))
                details+=$'\n'"- 설치 경로 확인 불가: $display"
            elif [[ -d "$install_apps" ]]; then
                for path in docs examples docs.war examples.war; do
                    if default_content_exists "$install_apps" "$path"; then
                        details+=$'\n'"- 설치 폴더 기본 콘텐츠 (사용 여부 확인): $display/$path"
                    elif [[ $? == 2 ]]; then
                        details+=$'\n'"- 설치 폴더 기본 콘텐츠 확인 불가: $display/$path"
                    else
                        continue
                    fi
                    incomplete=$((incomplete + 1))
                done
            fi
        fi
        evidence="- 기본 콘텐츠: ${found}건
- 추가 확인: ${incomplete}건$details"
        if (( incomplete && ! found )); then
            evidence="- 기본 콘텐츠: 확인 불가
- 추가 확인: ${incomplete}건$details"
        fi
        if (( found )); then
            result="VULNERABLE" status="취약"
            summary="Tomcat 배포 경로에 기본 샘플 또는 매뉴얼이 남아 있습니다."
        elif (( ! incomplete )); then
            result="GOOD" status="양호"
            summary="점검한 Tomcat 배포 경로에서 기본 샘플 또는 매뉴얼을 찾지 못했습니다."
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
