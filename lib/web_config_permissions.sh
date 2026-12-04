#!/bin/bash
# Inspect explicitly selected protected paths without reading their contents.

diagnose_web_config_permissions() {
    local approved_uid="$1" approved_gid="$2"
    shift 2
    local path metadata mode uid gid listing permissions ls_flags="-ld"
    local checked=0 exposed=0 unresolved=0
    local result="MANUAL" status="수동진단" evidence=""
    local summary="실제 운영에 적용된 보호 대상 설정 파일과 디렉터리를 지정하세요."
    if [[ "$(uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    fi

    for path in "$@"; do
        if [[ "$path" != /* || -L "${path%/}" || ( ! -f "$path" && ! -d "$path" ) ]] ||
            ! metadata="$(stat -c '%a %u %g' "$path" 2>/dev/null ||
                          stat -f '%OLp %u %g' "$path" 2>/dev/null)"; then
            unresolved=$((unresolved + 1))
            continue
        fi
        read -r mode uid gid <<< "$metadata"
        if [[ ! "$mode" =~ ^[0-7]{1,4}$ || ! "$uid" =~ ^[0-9]+$ || ! "$gid" =~ ^[0-9]+$ ]]; then
            unresolved=$((unresolved + 1))
            continue
        fi
        checked=$((checked + 1))
        if (( (8#$mode & 0007) != 0 )); then
            exposed=$((exposed + 1))
        elif ! listing="$(LC_ALL=C ls "$ls_flags" "$path" 2>/dev/null)"; then
            unresolved=$((unresolved + 1))
        else
            read -r permissions _ <<< "$listing"
            if [[ ! "$approved_uid" =~ ^[0-9]+$ || "$uid" != "$approved_uid" ||
                  "$permissions" == *+ || "$listing" == *$'\n'* ]] ||
                (( (8#$mode & 07020) != 0 )) ||
                { (( (8#$mode & 0070) != 0 )) &&
                  [[ ! "$approved_gid" =~ ^[0-9]+$ || "$gid" != "$approved_gid" ]]; }; then
                unresolved=$((unresolved + 1))
            fi
        fi
    done

    evidence="점검 경로 ${checked}개, 기타 사용자 권한 부여 ${exposed}개, 추가 확인 ${unresolved}개"
    if (( exposed )); then
        result="VULNERABLE"
        status="취약"
        summary="보호 대상 설정 파일 또는 디렉터리에 기타 사용자 권한이 부여되어 있습니다."
    elif (( checked && ! unresolved )); then
        result="GOOD"
        status="양호"
        summary="지정한 보호 경로의 접근 권한이 승인된 소유자와 그룹으로 제한됩니다."
    elif (( $# )); then
        summary="설정 경로, 소유 계정, 그룹 쓰기 권한 또는 확장 ACL을 확인하세요."
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "stat and ACL marker inspection" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
