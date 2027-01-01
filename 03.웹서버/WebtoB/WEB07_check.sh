#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | WebtoB | WEB-07 | 웹 서비스 경로 내 불필요한 파일 제거

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/results.sh" || exit 1
command_log_start
source "$SCRIPT_DIR/lib/web_service_state.sh" || exit 1
source "$SCRIPT_DIR/lib/web_instance.sh" || exit 1
web_instance_scope || exit 1


# Inspect the vendor default-content paths named by the CIIP guideline.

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
    entries=("$path"/*)
    if (( ${#entries[@]} )); then
        return 0
    fi
    return 3
)

diagnose_web_default_content() {
    local home="$1" marker="$2" installation_file="$3"
    shift 3
    local path code found=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="웹서버 설치 경로와 가이드의 샘플 및 매뉴얼 경로를 확인하세요."
    command_none "설치 경로 미지정 또는 확인 불가"
    if [[ "$home" == /* ]] &&
        home="$(ciip_web_directory "$home" logical 2>/dev/null)" &&
        [[ "$home" != / && -f "$home/bin/$marker" && -x "$home/bin/$marker" &&
           -f "$home/$installation_file" && -r "$home/$installation_file" && -s "$home/$installation_file" ]]; then
        for path in "$@"; do
            if default_content_exists "$home" "$path"; then
                found=$((found + 1))
                evidence+="- ${path}: 기본 콘텐츠 경로에 항목 존재"$'\n'
            else
                code=$?
                if [[ "$code" == 3 ]]; then
                    incomplete=$((incomplete + 1))
                    evidence+="- ${path}: 빈 폴더"$'\n'
                elif [[ "$code" == 2 ]]; then
                    incomplete=$((incomplete + 1))
                    evidence+="- ${path}: 확인 필요"$'\n'
                else
                    evidence+="- ${path}: 없음"$'\n'
                fi
            fi
        done
        if (( found )); then
            result="VULNERABLE"
            status="취약"
            summary="가이드의 기본 샘플 또는 매뉴얼 경로에 콘텐츠가 남아 있습니다."
        elif (( incomplete )); then
            summary="기본 파일 경로의 링크, 접근 권한 또는 남아 있는 디렉터리를 확인하세요."
        else
            result="GOOD"
            status="양호"
            summary="점검한 설치 경로에서 가이드의 기본 샘플 및 매뉴얼 경로가 확인되지 않았습니다."
        fi
    else
        evidence="- 설치 경로: 미지정 또는 확인 불가"
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        if [[ "$home" == /* ]]; then web_notes wn_paths "$home/docs/sample" "$home/docs/examples"
        elif [[ -n "${WEBTOB_HOME:-}${WEBTOB6_HOME_PATH:-}${WEBTOBDIR:-}" ]]; then evidence+=$'\n- 참고 docs/sample, docs/examples: 확인 불가 (지정한 설치 경로를 확인하지 못함)'
        else evidence+=$'\n- 참고 docs/sample, docs/examples: 확인 불가 (설치 경로 미지정)'; fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
# Select one WebtoB installation before collecting installation-scoped evidence.

webtob_install_home() {
    local home="" candidate
    for candidate in "${WEBTOB_HOME:-}" "${WEBTOB6_HOME_PATH:-}" "${WEBTOBDIR:-}"; do
        [[ -n "$candidate" ]] || continue
        candidate="${candidate%/}"
        candidate="${candidate:-/}"
        if [[ -n "$home" && "$home" != "$candidate" ]]; then
            return 1
        fi
        home="$candidate"
    done
    printf '%s' "$home"
}

ITEM_ID="WEB-07"
ITEM_NAME="웹 서비스 경로 내 불필요한 파일 제거"
GUIDELINE_PURPOSE="웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함"
GUIDELINE_THREAT="웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음"
GUIDELINE_CRITERIA_GOOD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우"
GUIDELINE_CRITERIA_BAD="기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우"
GUIDELINE_REMEDIATION="불필요한 파일 및 디렉터리를 제거하도록 설정"

home="$(webtob_install_home)" || home=""
marker=wscfl
installation_file=bin/wsboot
if [[ -n "$home" && -n "${WEBTOB_HOME:-${WEBTOB6_HOME_PATH:-}}" ]]; then
    marker=wsadmin
    if [[ -x "$home/bin/webtob" ]]; then
        marker=webtob
        if [[ -f "$home/bin/configValidator" ]]; then
            installation_file=bin/configValidator
        fi
    fi
fi
diagnose_web_default_content "$home" "$marker" "$installation_file" docs/manuals samples
