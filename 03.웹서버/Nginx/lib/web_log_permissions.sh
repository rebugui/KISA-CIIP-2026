#!/bin/bash
# Read configured log metadata without reading log contents.
read_web_log_mode() {
    local mode
    if ! mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_web_log_owner() {
    stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1" 2>/dev/null
}

web_log_owner_is_approved() {
    local owner
    owner="$(read_web_log_owner "$1")" &&
        [[ "$owner" =~ ^[0-9]+$ && ( "$owner" == 0 || "$owner" == "$approved_uid" ) ]]
}

web_log_group_is_approved() {
    local group
    group=$(stat -c '%g' "$1" 2>/dev/null || stat -f '%g' "$1" 2>/dev/null) &&
        [[ "$group" =~ ^[0-9]+$ && ( "$group" == 0 || "$group" == "$approved_gid" ) ]]
}

web_log_path_needs_acl_review() {
    local listing permissions
    [[ -n "$ls_flags" ]] || return 0
    listing="$(LC_ALL=C ls "$ls_flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$listing" == *$'\n'* || ! "$permissions" =~ ^[-d][-rwxstST]{9}[.@]?$ ]]
}

inspect_web_log_ancestors() {
    local child="$1" parent mode
    while [[ "$child" != / ]]; do
        parent="${child%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_web_log_mode "$parent")"; then
            incomplete=1
        elif (( (8#$mode & 01003) == 0003 )); then
            parent_unsafe=$((parent_unsafe + 1))
        else
            web_log_owner_is_approved "$parent" || owner_unknown=$((owner_unknown+1))
            if web_log_path_needs_acl_review "$parent"; then acl_unknown=$((acl_unknown+1)); fi
            if (( (8#$mode & 0022) != 0 )); then
                if (( (8#$mode & 01000) != 0 )); then
                    web_log_owner_is_approved "$child" || owner_unknown=$((owner_unknown+1))
                elif (( (8#$mode & 0002) != 0 )); then
                    incomplete=1
                elif ! web_log_group_is_approved "$parent"; then
                    group_unknown=$((group_unknown+1))
                fi
            fi
        fi
        child="$parent"
    done
}

diagnose_web_log_permissions() {
    local variable="$1" pid_file="$2" directory entry mode scan_status=1
    local directory_mask=0007 file_mask=0007 disallowed
    local requirement="기타 사용자 접근 제한"
    local ls_flags="" requested initial_files scanned=0
    local owner_variable="${variable%_DIR}_UID"
    local group_variable="${variable%_DIR}_GID"
    local approved_uid="${!owner_variable:-}" approved_gid="${!group_variable:-}"
    local owner_unknown=0 group_unknown=0 acl_unknown=0 metadata_errors=0
    local files=0 directories=0 unsafe=0 parent_unsafe=0 incomplete=0
    case "$variable" in
        CIIP_JEUS_LOG_DIR|CIIP_WEBTOB_LOG_DIR)
            directory_mask=07027
            file_mask=07137
            requirement="디렉터리 750 또는 파일 640의 허용 권한"
            ;;
    esac
    local result="MANUAL" status="수동진단" evidence=""
    local summary="${variable}에 실행 중인 서비스가 사용하는 로그 디렉터리의 절대 경로를 지정하세요."
    if [[ "$(uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    else
        case "$(LC_ALL=C ls --version 2>/dev/null)" in
            "ls (GNU coreutils)"*|"ls (uutils coreutils)"*) ls_flags="-ld" ;;
        esac
    fi
    shift 2
    if (( $# == 0 )); then
        set -- "${!variable:-}"
    fi
    for directory in "$@"; do
        requested="${directory%/}"
        if [[ "$directory" != /* || -L "$requested" ]] ||
            ! directory="$(cd -- "$directory" 2>/dev/null && pwd -P)" ||
            [[ "$directory" == / ]]; then
            incomplete=1
            continue
        fi
        scanned=$((scanned + 1))
        initial_files=$files
        scan_status=1
        if [[ "$requested" != "$directory" ]]; then incomplete=1; fi
        inspect_web_log_ancestors "$directory"
        while IFS= read -r -d '' entry; do
            if [[ -z "$entry" ]]; then
                IFS= read -r -d '' scan_status || scan_status=1
                break
            fi
            if [[ -n "$pid_file" && "$entry" == "$directory/$pid_file" ]]; then
                continue
            fi
            if [[ -L "$entry" ]]; then
                incomplete=1
                continue
            elif [[ -d "$entry" ]]; then
                directories=$((directories + 1))
                disallowed=$directory_mask
            elif [[ -f "$entry" ]]; then
                files=$((files + 1))
                disallowed=$file_mask
            else
                incomplete=1
                continue
            fi
            if ! mode="$(read_web_log_mode "$entry")"; then
                metadata_errors=$((metadata_errors+1))
                continue
            fi
            if (( (8#$mode & disallowed) != 0 )); then unsafe=$((unsafe+1)); fi
            web_log_owner_is_approved "$entry" || owner_unknown=$((owner_unknown+1))
            if (( (8#$mode & 0070) != 0 )) && ! web_log_group_is_approved "$entry"; then
                group_unknown=$((group_unknown+1))
            fi
            if web_log_path_needs_acl_review "$entry"; then acl_unknown=$((acl_unknown+1)); fi
        done < <(find "$directory" -print0 2>/dev/null && printf '\0%s\0' 0 || printf '\0%s\0' "$?")
        if [[ "$scan_status" != 0 ]] || (( initial_files == files )); then
            incomplete=1
        fi
    done

    evidence="디렉터리 ${directories}개, 파일 ${files}개, 권고 권한 초과 ${unsafe}개, 기타 사용자 변경 가능 상위 경로 ${parent_unsafe}개. 소유 UID 확인 필요 ${owner_unknown}건, 그룹 GID 확인 필요 ${group_unknown}건, ACL 확인 필요 ${acl_unknown}건, 권한 조회 실패 ${metadata_errors}건, 경로 전체 확인 실패 여부 ${incomplete} (0=아니오, 1=예)."
    if (( scanned )); then
        if [[ -n "$pid_file" ]] && (( ! files )); then
            summary="지정한 경로에 검사할 파일 로그가 없습니다. 표준 출력이나 외부 수집기를 사용한다면 저장소 접근 권한을 확인하세요."
        elif (( parent_unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="로그 디렉터리의 상위 경로에서 기타 사용자가 하위 경로 항목을 변경할 수 있습니다."
        elif (( unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="지정한 로그 범위에 ${requirement} 기준을 초과한 항목이 있습니다."
        elif (( incomplete || owner_unknown || group_unknown || acl_unknown || metadata_errors )); then
            summary="지정한 모든 경로의 파일 로그, 소유자, 확장 ACL, 링크 또는 조회 실패를 확인하세요. 승인된 서비스 UID와 GID는 ${owner_variable}, ${group_variable}에 지정하세요."
        else
            result="GOOD"
            status="양호"
            summary="지정한 로그 범위의 디렉터리 및 파일 소유자와 권한을 확인했습니다."
        fi
    fi

    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "find and stat (configured log directories)" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
