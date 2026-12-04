#!/bin/bash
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
    return 2
)

diagnose_web_default_content() {
    local home="$1" marker="$2" installation_file="$3"
    shift 3
    local path code found=0 incomplete=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="웹서버 설치 경로와 가이드의 샘플 및 매뉴얼 경로를 확인하세요."
    if [[ "$home" == /* ]] &&
        home="$(cd -- "$home" 2>/dev/null && pwd -P)" &&
        [[ "$home" != / && -f "$home/bin/$marker" && -x "$home/bin/$marker" &&
           -f "$home/$installation_file" && -r "$home/$installation_file" && -s "$home/$installation_file" ]]; then
        for path in "$@"; do
            if default_content_exists "$home" "$path"; then
                found=$((found + 1))
                evidence+="${path}: 기본 콘텐츠 경로에 항목 존재"$'\n'
            else
                code=$?
                if [[ "$code" == 2 ]]; then
                    incomplete=$((incomplete + 1))
                    evidence+="${path}: 확인 필요"$'\n'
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
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "local vendor default-content paths" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
