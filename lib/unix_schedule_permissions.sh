#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/unix_file_permissions.sh"

collect_schedule_files() {
    local directory="$1" entry
    if [[ ! -d "$directory" || ! -r "$directory" || ! -x "$directory" ]]; then
        unknown=$((unknown + 1))
        evidence+="$directory: 검색 불가"$'\n'
        return
    fi

    for entry in "$directory"/* "$directory"/.[!.]* "$directory"/..?*; do
        [[ -e "$entry" || -L "$entry" ]] || continue
        if [[ -d "$entry" && ! -L "$entry" ]]; then
            collect_schedule_files "$entry"
        else
            files+=("$entry")
        fi
    done
}

audit_unix_schedule_permissions() {
    local command_directory="$1"
    shift
    status="수동진단"
    inspection_summary="cron 및 at의 점검 범위나 파일 메타데이터를 확인할 수 없습니다."
    local file directory metadata mode uid allowed evidence="" ls_flags
    ls_flags="$(unix_access_ls_flags)"
    command_executed="perl stat 또는 ls로 crontab·at 관련 파일의 UID·권한 및 확장 권한 표시 조회"
    local checked=0 violations=0 unknown=0
    local files=("$command_directory/crontab" "$command_directory/at")
    diagnosis_result="MANUAL"

    for directory in "$@"; do
        [[ -e "$directory" || -L "$directory" ]] || continue
        if [[ -d "$directory" ]]; then
            collect_schedule_files "$directory"
        else
            files+=("$directory")
        fi
    done

    for file in "${files[@]}"; do
        [[ -e "$file" || -L "$file" ]] || continue
        if ! metadata=$(read_unix_file_metadata "$file") || [[ ! "$metadata" =~ ^([0-7]{4}):([0-9]+)$ ]]; then
            unknown=$((unknown + 1))
            evidence+="$file: 메타데이터 조회 불가"$'\n'
            continue
        fi
        mode="${BASH_REMATCH[1]}"
        uid="${BASH_REMATCH[2]}"
        allowed=0640
        case "$file" in
            "$command_directory/crontab"|"$command_directory/at") allowed=0750 ;;
        esac
        checked=$((checked + 1))
        evidence+="$file: 권한 $mode, UID $uid"$'\n'
        if [[ "$uid" != 0 ]] || (( (8#$mode & ~8#$allowed) != 0 )); then
            violations=$((violations + 1))
        elif ! unix_file_has_standard_access "$file" "$ls_flags"; then
            unknown=$((unknown + 1))
            evidence+="$file: 확장 권한 또는 조회 상태 추가 확인 필요"$'\n'
        fi
    done

    command_result="조회 ${checked}건, 기준 미충족 ${violations}건, 확인 불가 ${unknown}건"$'\n'"${evidence%$'\n'}"
    if (( violations > 0 )); then
        diagnosis_result="VULNERABLE"
        status="취약"
        inspection_summary="cron 또는 at 관련 파일이 소유자 또는 권한 기준을 충족하지 않습니다."
    elif (( checked > 0 && unknown == 0 )); then
        diagnosis_result="GOOD"
        status="양호"
        inspection_summary="확인한 cron 및 at 실행 파일과 설정 파일의 소유자와 권한이 기준을 충족합니다."
    fi
}
