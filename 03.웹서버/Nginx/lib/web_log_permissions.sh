#!/bin/bash
# Read configured log metadata without reading log contents.
declare -F command_exec >/dev/null || command_exec() (
    while [[ "$1" =~ ^[A-Z_][A-Z0-9_]*= ]]; do export "$1"; shift; done
    "$@"
)

declare -F command_value >/dev/null || command_value() { command_exec "$@"; }

read_web_log_mode() {
    local mode
    if ! mode="$(command_value stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(command_value stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

read_web_log_owner() {
    command_value stat -c '%u' "$1" 2>/dev/null || command_value stat -f '%u' "$1" 2>/dev/null
}

# Keep the paths behind the review counts. Only the report reads them.
web_log_review_note() {
    local shown
    ciip_display_name shown "$2"
    review_rows+="$1"$'\t'"$shown"$'\n'
}

web_log_missing_note() {
    local shown
    ciip_display_name shown "$1"
    [[ $'\n'"${web_log_missing_paths:-}"$'\n' == *$'\n'"  - $shown"$'\n'* || "${web_log_config_evidence:-}" == *"$shown"* ]] ||
        web_log_missing_paths+=$'\n'"  - $shown"
}

# One line per reason, owner or group: the count and up to five paths.
web_log_review_summary() {
    LC_ALL=C awk -F '\t' '
        !($1 in count) { order[++total]=$1 }
        { count[$1]++ }
        !seen[$1,$2]++ { if (++paths[$1] <= 5) list[$1]=list[$1] (paths[$1]>1 ? ", " : "") $2 }
        END {
            for (i=1; i<=total; i++) {
                reason=order[i]
                more=paths[reason]>5 ? " 외 " paths[reason]-5 "개" : ""
                print "  - " reason ": " count[reason] "건 (" list[reason] more ")"
            }
        }' <<< "${review_rows%$'\n'}"
}

web_log_owner_is_approved() {
    local owner
    owner="$(read_web_log_owner "$1")" || owner=""
    web_log_owner_label="소유 UID 확인 불가"
    [[ ! "$owner" =~ ^[0-9]+$ ]] || web_log_owner_label="소유 UID $owner"
    [[ "$owner" =~ ^[0-9]+$ && ( "$owner" == 0 || "$owner" == "$approved_uid" ) ]]
}

web_log_group_is_approved() {
    local group
    group=$(command_value stat -c '%g' "$1" 2>/dev/null || command_value stat -f '%g' "$1" 2>/dev/null) || group=""
    web_log_group_label="그룹 GID 확인 불가"
    [[ ! "$group" =~ ^[0-9]+$ ]] || web_log_group_label="그룹 GID $group"
    [[ "$group" =~ ^[0-9]+$ && ( "$group" == 0 || "$group" == "$approved_gid" ) ]]
}

# 0: 그룹 구성원이 root·승인 UID뿐, 1: 다른 구성원 있음, 2: 확인 불가.
web_log_group_member_state() {
    local gid="$1" passwd=/etc/passwd group=/etc/group shadow=""
    [[ -f "$passwd" && -r "$passwd" && -f "$group" && -r "$group" ]] || return 2
    declare -F ciip_external_account_source >/dev/null || return 2
    ! ciip_external_account_source passwd || return 2
    ! ciip_external_account_source group || return 2
    if [[ -f /etc/gshadow && -r /etc/gshadow ]]; then shadow=/etc/gshadow; fi
    command_exec CIIP_LOG_GID="$gid" CIIP_LOG_UID="$approved_uid" awk -F: '
        function members(text,    list, n, i) {
            n=split(text, list, ",")
            for (i=1; i<=n; i++) {
                if (!(list[i] in uid)) unknown=1
                else if (uid[list[i]] != 0 && uid[list[i]] != approved) other=1
            }
        }
        # Anyone who knows the password of a group can join it.
        function password(text) { if (text !~ /^(x|[!*].*)?$/) unknown=1 }
        BEGIN { gid=ENVIRON["CIIP_LOG_GID"]; approved=ENVIRON["CIIP_LOG_UID"] }
        FILENAME == ARGV[1] {
            uid[$1]=$3
            if ($4 == gid && $3 != 0 && $3 != approved) other=1
            next
        }
        FILENAME == ARGV[3] {
            if ($1 in names) { password($2); members($3); members($4) }
            next
        }
        $3 == gid { found=1; names[$1]=1; password($2); members($4) }
        END { exit other ? 1 : (unknown || !found) ? 2 : 0 }
    ' "$passwd" "$group" ${shadow:+"$shadow"}
}

web_log_path_needs_acl_review() {
    local listing permissions
    [[ -n "$ls_flags" ]] || return 0
    listing="$(command_value LC_ALL=C ls "$ls_flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$listing" == *$'\n'* || ! "$permissions" =~ ^[-d][-rwxstST]{9}[.@]?$ ]]
}

inspect_web_log_ancestors() {
    local child="$1" parent mode shown_parent
    while [[ "$child" != / ]]; do
        parent="${child%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_web_log_mode "$parent")"; then
            incomplete=1
            web_log_review_note "상위 폴더 권한 조회 실패" "$parent"
        elif (( (8#$mode & 01003) == 0003 )); then
            parent_unsafe=$((parent_unsafe + 1))
            ciip_display_name shown_parent "$parent"
            [[ "$parent_paths" == *" [$shown_parent]"* ]] || parent_paths+=" [$shown_parent]"
        else
            web_log_owner_is_approved "$parent" || { owner_unknown=$((owner_unknown+1)); web_log_review_note "$web_log_owner_label" "$parent"; }
            if web_log_path_needs_acl_review "$parent"; then acl_unknown=$((acl_unknown+1)); web_log_review_note "ACL 확인 필요" "$parent"; fi
            if (( (8#$mode & 0022) != 0 )); then
                if (( (8#$mode & 01000) != 0 )); then
                    web_log_owner_is_approved "$child" || { owner_unknown=$((owner_unknown+1)); web_log_review_note "$web_log_owner_label" "$child"; }
                elif (( (8#$mode & 0002) != 0 )); then
                    incomplete=1
                    web_log_review_note "상위 폴더의 기타 사용자 쓰기 권한" "$parent"
                elif ! web_log_group_is_approved "$parent"; then
                    group_unknown=$((group_unknown+1))
                    web_log_review_note "$web_log_group_label" "$parent"
                fi
            fi
        fi
        child="$parent"
    done
}

web_log_directory() {
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        source "$SCRIPT_DIR/lib/web_service_state.sh" || return 1
        ciip_web_directory "$1" logical 2>/dev/null
        return
    fi
    cd -- "$1" 2>/dev/null && pwd -P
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
    local group_write_unknown=0 members gid
    if [[ -z "${CIIP_COMMAND_LOG:-}" ]] && declare -F command_log_start >/dev/null; then command_log_start; fi
    local parent_paths="" unsafe_paths="" unread_paths="" shown_entry
    local review_rows="" review_summary="" web_log_missing_paths="" web_log_owner_label="" web_log_group_label=""
    case "$variable" in
        CIIP_JEUS_LOG_DIR|CIIP_WEBTOB_LOG_DIR)
            directory_mask=05027
            file_mask=05037
            requirement="디렉터리 750 또는 파일 640의 허용 권한"
            ;;
    esac
    local result="MANUAL" status="수동진단" evidence=""
    local summary="${variable}에 실행 중인 서비스가 사용하는 로그 디렉터리의 절대 경로를 지정하세요."
    if [[ "$(command_exec uname -s)" == Darwin ]]; then
        ls_flags="-lde"
    else
        case "$(command_exec LC_ALL=C ls --version 2>/dev/null)" in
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
            ! directory="$(web_log_directory "$directory")" ||
            [[ "$directory" == / ]]; then
            incomplete=1
            [[ -z "$requested" ]] || web_log_review_note "절대 경로가 아니거나 링크이거나 열 수 없음" "$requested"
            continue
        fi
        scanned=$((scanned + 1))
        initial_files=$files
        scan_status=1
        if [[ "$requested" != "$directory" ]]; then
            incomplete=1
            web_log_review_note "링크가 포함된 경로" "$requested"
        fi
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
                web_log_review_note "심볼릭 링크" "$entry"
                continue
            elif [[ -d "$entry" ]]; then
                directories=$((directories + 1))
                disallowed=$directory_mask
            elif [[ -f "$entry" ]]; then
                files=$((files + 1))
                disallowed=$file_mask
            else
                incomplete=1
                web_log_review_note "일반 파일이 아님" "$entry"
                continue
            fi
            if ! mode="$(read_web_log_mode "$entry")"; then
                metadata_errors=$((metadata_errors+1))
                ciip_display_name shown_entry "$entry"
                unread_paths+=$'\n'"  - $shown_entry"
                continue
            fi
            # WebtoB 파일의 초과가 그룹 쓰기뿐이면 그룹에 다른 구성원이 없을 때만 허용한다.
            if [[ "$variable" == CIIP_WEBTOB_LOG_DIR && -f "$entry" ]] &&
                (( (8#$mode & disallowed) == 8#020 )) && web_log_group_is_approved "$entry"; then
                members=0
                gid=$(command_value stat -c '%g' "$entry" 2>/dev/null || command_value stat -f '%g' "$entry" 2>/dev/null) &&
                    { web_log_group_member_state "$gid" || members=$?; } || members=2
                case "$members" in
                    0) disallowed=0 ;;
                    2) disallowed=0; group_write_unknown=$((group_write_unknown+1)) ;;
                esac
            fi
            if (( (8#$mode & disallowed) != 0 )); then
                unsafe=$((unsafe+1))
                ciip_display_name shown_entry "$entry"
                unsafe_paths+=$'\n'"  - $shown_entry (권한 $mode)"
            fi
            web_log_owner_is_approved "$entry" || { owner_unknown=$((owner_unknown+1)); web_log_review_note "$web_log_owner_label" "$entry"; }
            if (( (8#$mode & 0070) != 0 )) && ! web_log_group_is_approved "$entry"; then
                group_unknown=$((group_unknown+1))
                web_log_review_note "$web_log_group_label" "$entry"
            fi
            if web_log_path_needs_acl_review "$entry"; then acl_unknown=$((acl_unknown+1)); web_log_review_note "ACL 확인 필요" "$entry"; fi
        done < <(command_exec find "$directory" -print0 2>/dev/null && printf '\0%s\0' 0 || printf '\0%s\0' "$?")
        if [[ "$scan_status" != 0 ]] || (( initial_files == files )); then
            incomplete=1
            if [[ "$scan_status" != 0 ]]; then web_log_review_note "하위 경로 목록 조회 실패" "$directory"
            else web_log_review_note "로그 파일 없음" "$directory"; fi
        fi
    done

    # An item can pass what it read from the configuration.
    if [[ -n "${web_log_config_incomplete:-}" ]]; then incomplete=1; fi

    # Items define this existence check for log targets outside the reviewed directories.
    if (( scanned && ! unsafe )) && declare -F web_log_other_targets >/dev/null &&
        web_log_other_targets "$@"; then
        incomplete=1
    fi

    evidence="- 디렉터리: ${directories}개
- 파일: ${files}개
- 권고 권한 초과: ${unsafe}개
- 기타 사용자 변경 가능 상위 경로: ${parent_unsafe}개
- 소유 UID 확인 필요: ${owner_unknown}건
- 그룹 GID 확인 필요: ${group_unknown}건
- ACL 확인 필요: ${acl_unknown}건
- 권한 조회 실패: ${metadata_errors}건"
    if (( incomplete )); then evidence+=$'\n- 경로 전체 확인: 확인 불가'
    else evidence+=$'\n- 경로 전체 확인: 완료'; fi
    (( ! group_write_unknown )) || evidence+=$'\n'"- 그룹 쓰기 파일의 그룹 구성원 확인 불가: ${group_write_unknown}건"
    [[ -z "$unsafe_paths" ]] || evidence+=$'\n'"- 권고 권한을 초과한 경로:${unsafe_paths}"
    [[ -z "$unread_paths" ]] || evidence+=$'\n'"- 권한을 읽지 못한 경로:${unread_paths}"
    if [[ -n "$review_rows" ]] && review_summary="$(web_log_review_summary)"; then
        evidence+=$'\n'"- 확인이 필요한 경로:"$'\n'"$review_summary"
    fi
    [[ -z "$web_log_missing_paths" ]] || evidence+=$'\n'"- 점검 대상에 없는 로그 경로:${web_log_missing_paths}"
    [[ -z "${web_log_config_evidence:-}" ]] || evidence+=$'\n'"$web_log_config_evidence"
    [[ -z "$parent_paths" ]] || evidence+=$'\n'"- 해당 상위 경로:${parent_paths}"
    if (( scanned )); then
        if [[ -n "$pid_file" ]] && (( ! files )); then
            summary="지정한 경로에 검사할 파일 로그가 없습니다. 표준 출력이나 외부 수집기를 사용한다면 저장소 접근 권한을 확인하세요."
        elif (( unsafe )); then
            result="VULNERABLE"
            status="취약"
            summary="지정한 로그 범위에 ${requirement} 기준을 초과한 항목이 있습니다."
        elif (( parent_unsafe )); then
            summary="기타 사용자가 변경할 수 있는 상위 디렉터리가 있습니다. 근거의 상위 경로 권한을 확인하세요."
        elif (( incomplete || owner_unknown || group_unknown || acl_unknown || metadata_errors )); then
            summary="지정한 모든 경로의 파일 로그, 소유자, 확장 ACL, 링크 또는 조회 실패를 확인하세요. 승인된 서비스 UID와 GID는 ${owner_variable}, ${group_variable}에 지정하세요."
        elif (( group_write_unknown )); then
            summary="그룹 쓰기 권한이 있는 로그의 그룹 구성원을 확인할 수 없습니다. 다른 사용자가 속해 있는지 확인하세요."
        else
            result="GOOD"
            status="양호"
            summary="지정한 로그 범위의 디렉터리 및 파일 소유자와 권한을 확인했습니다."
        fi
    fi

    if source "$SCRIPT_DIR/lib/web_service_state.sh" && source "$SCRIPT_DIR/lib/web_notes.sh"; then
        web_notes wn_logs "$variable" "$@"
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}
