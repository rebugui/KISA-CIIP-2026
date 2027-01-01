#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : MySQL 옵션 파일, 데이터 디렉터리와 redo 로그 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

read_mode() {
    local mode
    if ! mode="$(command_exec stat -c '%a' "$1" 2>/dev/null)"; then
        mode="$(command_exec stat -f '%Op' "$1" 2>/dev/null)" || return 1
        [[ "$mode" =~ ^[0-7]{5,6}$ ]] || return 1
        mode="${mode: -4}"
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

has_uncertain_acl() {
    local listing permissions
    local flags=-ld
    if [[ "$(command_exec uname -s)" == Darwin ]]; then flags=-lde; fi
    listing="$(command_exec LC_ALL=C ls "$flags" "$1" 2>/dev/null)" || return 0
    read -r permissions _ <<< "$listing"
    [[ "$permissions" == *+ || "$listing" == *$'\n'* ]]
}

has_trusted_owner() {
    local owner
    owner="$(command_exec stat -c '%u' "$1" 2>/dev/null || command_exec stat -f '%u' "$1" 2>/dev/null)" || return 1
    [[ "$owner" == 0 ]] && return 0
    # The account that runs the server manages its own option files.
    [[ -n "$server_uids" && " $server_uids " == *" $owner "* ]]
}

# 확인한 경로를 [현황]에 적는다: note_path 경로 권한 결과
note_path() {
    local name owner uid shown_owner directory=0
    ciip_display_name name "$1"
    paths+=$'\n'"- $name: 권한 ${2:-확인 불가}, $3"
    if [[ -n "$2" && -d "$1" && ! -L "$1" ]]; then
        if ! ciip_reference_begin; then
            paths+=", 소유자 확인 불가"
            return 0
        fi
        directory=1
    fi
    if [[ -n "$2" && ( -f "$1" || "$directory" == 1 ) ]]; then
        if owner=$(command_exec LC_ALL=C stat -c '%u %U' "$1" 2>/dev/null || command_exec LC_ALL=C stat -f '%u %Su' "$1" 2>/dev/null); then
            uid=${owner%% *}
            owner=${owner#* }
            if [[ -z "$owner" || "$owner" == UNKNOWN ]]; then owner="$uid"; fi
            ciip_display_name shown_owner "$owner"
        else
            shown_owner="확인 불가"
        fi
        if (( directory )); then ciip_reference_end; fi
        paths+=", 소유자 $shown_owner"
    fi
}

inspect_config_ancestors() {
    local child="$1" physical parent mode
    if ! physical="$(cd -P -- "$child" 2>/dev/null &&
        ciip_exec_with_display "cd -P -- $(command_quote "$child") && " "" pwd -P)" || [[ "$physical" != "$child" ]]; then
        incomplete=$((incomplete + 1))
        note_path "$child" "" "실제 경로 확인 실패 또는 심볼릭 링크 포함"
        return 0
    fi
    while [[ "$child" != / ]]; do
        parent="${child%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_mode "$parent")"; then
            incomplete=$((incomplete + 1))
            note_path "$parent" "" "상위 디렉터리 권한 조회 실패"
        elif (( (8#$mode & 01003) == 0003 )); then
            exposed=$((exposed + 1))
            note_path "$parent" "$mode" "기타 사용자가 항목을 바꿀 수 있음"
        elif ! has_trusted_owner "$parent" || has_uncertain_acl "$parent" || {
            (( (8#$mode & 0022) != 0 )) &&
            { (( (8#$mode & 01000) == 0 )) || ! has_trusted_owner "$child"; }
        }; then
            incomplete=$((incomplete + 1))
            note_path "$parent" "$mode" "소유자, 그룹 쓰기 권한 또는 ACL 확인 필요"
        fi
        child="$parent"
    done
}

inspect_config_directory() {
    local directory="${1%/}" mode visited
    directory="${directory:-/}"
    for visited in ${seen_directories[@]+"${seen_directories[@]}"}; do
        [[ "$directory" != "$visited" ]] || return 0
    done
    if [[ -L "$directory" || ! -d "$directory" || ! -r "$directory" || ! -x "$directory" ]] ||
       ! mode="$(read_mode "$directory")"; then
        incomplete=$((incomplete + 1))
        note_path "$directory" "" "디렉터리를 읽을 수 없거나 심볼릭 링크임"
        return 1
    fi
    seen_directories+=("$directory")
    if (( (8#$mode & 0003) == 0003 )); then
        exposed=$((exposed + 1))
        note_path "$directory" "$mode" "기타 사용자가 항목을 바꿀 수 있음"
    elif (( (8#$mode & 0022) != 0 )) || ! has_trusted_owner "$directory" || has_uncertain_acl "$directory"; then
        incomplete=$((incomplete + 1))
        note_path "$directory" "$mode" "소유자, 그룹 쓰기 권한 또는 ACL 확인 필요"
    else
        note_path "$directory" "$mode" "적절"
    fi
    inspect_config_ancestors "$directory"
}

inspect_config() {
    local path="$1" depth="$2" line directive target mode child visited section="" value
    local group_re='^[[:blank:]]*\[([^]]+)\]' data_re='^[[:blank:]]*datadir[[:blank:]]*=[[:blank:]]*(.*)$'
    if [[ "$path" != /* || -L "$path" || ! -f "$path" || ! -r "$path" ]] ||
        (( depth > 16 || checked >= 1024 )) || ! mode="$(read_mode "$path")"; then
        include_unknown=1
        incomplete=$((incomplete + 1))
        note_path "$path" "" "없거나 읽을 수 없음, 심볼릭 링크 또는 포함 한도 초과"
        return 0
    fi
    for visited in ${seen[@]+"${seen[@]}"}; do
        [[ "$path" != "$visited" ]] || return 0
    done
    seen+=("$path")
    inspect_config_directory "${path%/*}" || true
    checked=$((checked + 1))
    if (( (8#$mode & 0022) != 0 )); then
        exposed=$((exposed + 1))
        note_path "$path" "$mode" "그룹 또는 기타 사용자가 수정할 수 있음"
    elif ! has_trusted_owner "$path" || has_uncertain_acl "$path"; then
        incomplete=$((incomplete + 1))
        note_path "$path" "$mode" "소유자 또는 ACL 확인 필요"
    else
        note_path "$path" "$mode" "적절"
    fi

    # Option files can contain login passwords. Record only the lines examined below.
    if command_exec LC_ALL=C grep -E '^[[:blank:]]*!include' -- "$path" >/dev/null 2>&1; then
        include_found=1
    elif [[ $? != 1 ]]; then
        include_unknown=1
    fi
    while IFS= read -r line || [[ -n "$line" ]]; do
        line="${line%$'\r'}"
        if [[ "$line" =~ $group_re ]]; then
            section="${BASH_REMATCH[1]}"
        elif [[ "$section" =~ ^(mysqld|server|mysqld-debug|mariadb|mariadbd)$ && "$line" =~ $data_re ]]; then
            value="${BASH_REMATCH[1]%%#*}"
            value="${value%"${value##*[![:blank:]]}"}"
            case "$value" in
                \"*\"|\'*\') value="${value:1:${#value}-2}" ;;
            esac
            value="${value%/}"
            if [[ "$value" != /* || ( -n "$config_data" && "$value" != "$config_data" ) ]]; then
                data_conflict=1
            fi
            config_data="$value"
        fi
        [[ "$line" =~ ^[[:blank:]]*!include ]] || continue
        if [[ ! "$line" =~ ^[[:blank:]]*!(include|includedir)[[:blank:]]+(/[^[:space:]#]+)[[:blank:]]*$ ]]; then
            incomplete=$((incomplete + 1))
            continue
        fi
        directive="${BASH_REMATCH[1]}"
        target="${BASH_REMATCH[2]}"
        if [[ "$directive" == include ]]; then
            inspect_config "$target" "$((depth + 1))"
        elif inspect_config_directory "$target"; then
            for child in "${target%/}"/*.cnf; do
                [[ -e "$child" || -L "$child" ]] || continue
                inspect_config "$child" "$((depth + 1))"
            done
        fi
    done < "$path"
}

# Existence only: standard option files and the server account's home directory.
# 서버가 읽을 수 있는 옵션 파일 후보를 candidates에 넣는다.
find_option_files() {
    candidates=(/etc/my.cnf /etc/mysql/my.cnf /usr/local/mysql/etc/my.cnf /usr/local/mysql/my.cnf)
    local uid entry home listed
    [[ -z "${MYSQL_HOME:-}" ]] || candidates+=("${MYSQL_HOME%/}/my.cnf")
    for uid in $server_uids; do
        [[ "$uid" != 0 ]] || continue
        entry=$(command_exec getent passwd "$uid" 2>/dev/null) || continue
        IFS=: read -r _ _ _ _ _ home _ <<< "$entry"
        [[ -z "$home" || "$home" == / ]] || candidates+=("${home%/}/my.cnf" "${home%/}/.my.cnf")
    done
    # 배포판이 정한 경로는 같은 패키지의 클라이언트 도움말에 나온다.
    if listed=$(command_exec LC_ALL=C mysql --no-defaults --help 2>/dev/null); then
        for entry in $(awk '/^Default options are read/ { getline; print; exit }' <<< "$listed"); do
            [[ "$entry" != /* ]] || candidates+=("$entry")
        done
    fi
    for entry in $process_files; do candidates+=("$entry"); done
}

# 배포판은 표준 위치를 심볼릭 링크로 둔다. 링크가 있는 디렉터리도 확인한다.
resolve_option_file() {
    local depth target path
    resolved="$1"
    for (( depth=0; depth<16; depth++ )); do
        [[ -L "$resolved" ]] || return 0
        target=$(command_exec readlink "$resolved" 2>/dev/null) && [[ -n "$target" ]] || return 0
        ciip_display_name path "$resolved"
        paths+=$'\n'"- $path: 심볼릭 링크, 대상 $target"
        inspect_config_directory "${resolved%/*}" || true
        if [[ "$target" != /* ]]; then target="$(cd -P -- "${resolved%/*}" 2>/dev/null && pwd -P)/$target" || return 0; fi
        resolved="$target"
    done
}

has_uninspected_option_file() {
    local candidate visited found
    for candidate in "${candidates[@]}"; do
        [[ -e "$candidate" ]] || continue
        found=0
        for visited in ${seen[@]+"${seen[@]}"}; do
            [[ ! "$candidate" -ef "$visited" ]] || found=1
        done
        (( found )) || return 0
    done
    return 1
}

# getent group에는 주 그룹으로만 소속된 계정이 나오지 않는다.
private_server_gid() {
    local uid="${server_uids% }" account user owner gid group members
    account=$(command_exec getent passwd "$uid" 2>/dev/null) || return 1
    IFS=: read -r user _ owner gid _ <<< "$account"
    [[ "$owner" == "$uid" && "$gid" =~ ^[0-9]+$ && -n "$user" && "$account" != *$'\n'* ]] || return 1
    group=$(command_exec getent group "$gid" 2>/dev/null) || return 1
    [[ "$group" != *$'\n'* && "$group" =~ ^[^:]+:[^:]*:([0-9]+):([^:]*)$ ]] || return 1
    members="${BASH_REMATCH[2]}"
    [[ "${BASH_REMATCH[1]}" == "$gid" && ( -z "$members" || "$members" == "$user" ) ]] || return 1
    # 전체 계정 목록은 보고서에 남기지 않는다.
    getent passwd 2>/dev/null | LC_ALL=C awk -F: -v gid="$gid" -v uid="$uid" -v user="$user" '
        NF != 7 || $4 !~ /^[0-9]+$/ { bad=1 }
        $4 == gid { count++; if ($3 != uid || $1 != user) bad=1 }
        END { exit (bad || count != 1) }
    ' || return 1
    printf '%s' "$gid"
}

data_group_is_private() {
    local gid
    if [[ -z "$private_gid" ]]; then
        private_gid=$(private_server_gid) || private_gid=unknown
    fi
    [[ "$private_gid" != unknown ]] || return 1
    gid=$(command_exec stat -c '%g' "$1" 2>/dev/null || command_exec stat -f '%g' "$1" 2>/dev/null) || return 1
    [[ "$gid" == "$private_gid" ]]
}

# 접근 경로가 막혀 있으면 하위의 쓰기 비트만으로 실제 수정 가능성을 단정하지 않는다.
inspect_data_entry() {
    local path="$1" kind="$2" reachable="$3" mode entry reason
    if [[ -L "$path" ]] || ! mode="$(read_mode "$path")" ||
        { [[ "$kind" == file ]] && [[ ! -f "$path" ]]; } ||
        { [[ "$kind" != file ]] && [[ ! -d "$path" || ! -r "$path" || ! -x "$path" ]]; }; then
        incomplete=$((incomplete + 1))
        note_path "$path" "" "데이터 경로 조회 실패 또는 심볼릭 링크"
        return 0
    fi
    if [[ "$kind" != file ]] && (( !(8#$mode & 0001) )); then reachable=0; fi
    if (( reachable && (8#$mode & 0002) )); then
        exposed=$((exposed + 1))
        reason="기타 사용자 수정 가능"
    elif (( 8#$mode & 0002 )) || ! has_trusted_owner "$path" || has_uncertain_acl "$path" ||
        { (( 8#$mode & 0020 )) && ! data_group_is_private "$path"; }; then
        incomplete=$((incomplete + 1))
        reason="경로 접근, 그룹 쓰기 권한, 소유자 또는 ACL 확인 필요"
        if (( ! reachable && (8#$mode & 0022) )); then reason="쓰기 권한 있음, 일반 사용자의 경로 통과 여부 확인 필요"; fi
    else
        reason="적절"
        if (( 8#$mode & 0020 )); then reason="서버 계정 전용 기본 그룹(GID $private_gid) 쓰기"; fi
    fi
    note_path "$path" "$mode" "$reason"
    case "$kind" in
        data)
            for entry in "$path"/ib_logfile*; do
                [[ -e "$entry" || -L "$entry" ]] || continue
                inspect_data_entry "$entry" file "$reachable"
            done
            entry="$path/#innodb_redo"
            if [[ -e "$entry" || -L "$entry" ]]; then inspect_data_entry "$entry" redo "$reachable"; fi ;;
        redo)
            for entry in "$path"/*; do
                [[ -e "$entry" || -L "$entry" ]] || continue
                inspect_data_entry "$entry" file "$reachable"
            done ;;
    esac
}

# 링크를 따라가되 링크 자체를 바꿀 수 있는 위치도 따로 표시한다.
check_data_links() {
    local rest="${1#/}" dir=/ name target mode hops=0
    while [[ -n "$rest" ]]; do
        name="${rest%%/*}"
        if [[ "$rest" == */* ]]; then rest="${rest#*/}"; else rest=""; fi
        [[ -n "$name" ]] || continue
        if [[ -L "$dir$name" ]]; then
            hops=$((hops + 1))
            (( hops <= 40 )) || return 1
            if ! mode=$(read_mode "$dir") || (( 8#$mode & 0002 )) || has_uncertain_acl "$dir"; then
                incomplete=$((incomplete + 1))
                note_path "$dir" "${mode:-}" "데이터 경로 링크 교체 가능 여부 확인 필요"
            fi
            target=$(command_exec readlink "$dir$name" 2>/dev/null) || return 1
            [[ "$target" != /* ]] || dir=/
            rest="$target/$rest"
        else
            dir+="$name/"
        fi
    done
}

inspect_server_data() {
    local data="${process_data:-$config_data}" parent mode reachable=1 physical cwd="" candidate shown cwd_unavailable=0
    if [[ "$OSTYPE" == linux* && "$server_pid" =~ ^[1-9][0-9]*$ ]]; then
        if cwd=$(command_exec readlink "/proc/$server_pid/cwd" 2>/dev/null) && [[ "$cwd" == /* ]]; then
            ciip_display_name shown "$cwd"
            paths+=$'\n'"- 서버 작업 디렉터리(PID $server_pid): $shown"
            data="${data:-$cwd}"
        else
            cwd=""
            cwd_unavailable=1
            paths+=$'\n'"- 서버 작업 디렉터리(PID $server_pid): 조회 불가"
        fi
    fi
    for candidate in "$config_data" "$cwd"; do
        if [[ -n "$candidate" && ! "$candidate" -ef "$data" ]]; then data_conflict=1; fi
    done
    if [[ -z "$server_uids" || "$data" != /* || "$data" == *[[:cntrl:]]* ]] ||
        (( process_unknown || data_conflict )) ||
        ! physical=$(cd -P -- "$data" 2>/dev/null && pwd -P) || [[ "$physical" == / ]] ||
        ! check_data_links "$data"; then
        incomplete=$((incomplete + 1))
        paths+=$'\n- 데이터 디렉터리: 실행 중인 서버의 실제 경로 확인 불가'
        if (( data_conflict )); then paths+=$'\n- datadir와 서버 작업 경로의 일치 여부 확인 필요'; fi
        if [[ "$data" == /* ]]; then note_path "$data" "" "데이터 경로 확인 필요"; fi
        return 0
    fi
    if (( cwd_unavailable )); then
        paths+=$'\n- 서버 작업 디렉터리를 조회하지 못해 datadir 설정값으로 확인'
    fi
    # 옵션 파일은 서버를 시작한 뒤 바뀌었을 수 있으므로 그것만으로 양호를 내지 않는다.
    if [[ -z "$cwd" && -z "$process_data" ]]; then
        incomplete=$((incomplete + 1))
        paths+=$'\n- 옵션 파일의 datadir를 실행 중인 서버가 쓰는지 확인 필요'
    fi
    if [[ "$physical" != "$data" ]]; then
        ciip_display_name shown "$data"
        paths+=$'\n'"- 지정 데이터 경로: $shown"
    fi
    data="$physical"
    parent="$data"
    while [[ "$parent" != / ]]; do
        parent="${parent%/*}"
        parent="${parent:-/}"
        if ! mode="$(read_mode "$parent")" || has_uncertain_acl "$parent"; then
            reachable=0
            incomplete=$((incomplete + 1))
            note_path "$parent" "" "상위 경로 접근 권한 확인 필요"
        elif (( !(8#$mode & 0001) )); then
            reachable=0
        fi
    done
    paths+=$'\n- 데이터 디렉터리 및 redo 로그'
    inspect_data_entry "$data" data "$reachable"
}

# 일부 MySQL 이미지에는 ps가 없다. Linux status의 유효 UID와 PID를 함께 읽는다.
server_processes() {
    local rows file pid
    if rows=$(command_exec LC_ALL=C UNIX95=1 ps -e -o pid= -o uid= -o comm= 2>/dev/null); then
        # comm 전체가 서버 이름이어야 한다. ps가 이름을 줄인 경우 원문도 대조한다.
        local uid name comm
        while read -r pid uid name; do
            if [[ "$OSTYPE" != linux* && "$name" == /* ]]; then name="${name##*/}"; fi
            [[ "$pid" =~ ^[1-9][0-9]*$ && "$uid" =~ ^[0-9]+$ && "$name" =~ $daemon_re ]] || continue
            if [[ "$OSTYPE" == linux* && -r "/proc/$pid/comm" ]]; then
                IFS= read -r comm < "/proc/$pid/comm" && [[ "$comm" == "$name" ]] || continue
            fi
            printf '%s %s\n' "$pid" "$uid"
        done <<< "$rows"
        return 0
    fi
    [[ "$OSTYPE" == linux* ]] || return 1
    for file in /proc/[0-9]*/status; do
        [[ -r "$file" ]] || continue
        pid="${file%/status}"
        command_value awk -v daemon="$daemon_re" -v pid="${pid##*/}" '
            # 이름 앞뒤의 공백도 이름의 일부이므로 고정 구분자(탭)만 뺀다.
            /^Name:\t/ { name=substr($0, 7) }
            $1=="State:" { state=$2 }
            $1=="Uid:" { uid=$3 }
            END { if (name ~ daemon && state ~ /^[A-WY]$/ && uid ~ /^[0-9]+$/) print pid, uid }
        ' "$file" 2>/dev/null || continue
    done
}

server_arguments() {
    if [[ "$OSTYPE" == linux* && "$server_pid" =~ ^[1-9][0-9]*$ && -r "/proc/$server_pid/cmdline" ]]; then
        # NUL로 나뉜 인수 중 경로를 정하는 옵션만 사용한다.
        local arg next=0 read_arg=0
        while IFS= read -r -d '' arg; do
            read_arg=1
            [[ "$arg" != *$'\n'* ]] || return 1
            if (( next )); then printf 'D%s\n' "$arg"; next=0; continue; fi
            case "$arg" in
                --defaults-file=/*|--defaults-extra-file=/*) printf 'F%s\n' "${arg#*=}" ;;
                --datadir=*) printf 'D%s\n' "${arg#*=}" ;;
                --datadir) next=1 ;;
                --no-defaults) printf 'N\n' ;;
            esac
        done 2>/dev/null < "/proc/$server_pid/cmdline" || read_arg=0
        if (( read_arg )); then
            (( ! next ))
            return
        fi
    fi
    command_exec LC_ALL=C UNIX95=1 ps -e -o args= 2>/dev/null |
        awk -v daemon="$daemon_re" '{ name=$1; sub(/.*\//, "", name) } name ~ daemon {
            for (i=2; i<=NF; i++) {
                if ($i ~ /^--defaults-(extra-)?file=\//) { sub(/^[^=]*=/, "", $i); print "F" $i }
                else if ($i ~ /^--datadir=/) { sub(/^--datadir=/, "", $i); print "D" $i }
                else if ($i == "--datadir") { i++; print "D" $i }
                else if ($i == "--no-defaults") print "N"
            }
        }'
}

diagnose() {
    local path checked=0 exposed=0 incomplete=0 server_uids=""
    local include_found=0 include_unknown=0 config_data="" data_conflict=0
    local process_data="" private_gid="" process_unknown=0 args entry
    local daemon_re='^(mysqld|mariadbd|mysqld-debug|mysqld[.]bin)$'
    local rows server_pid="" uid no_defaults=0
    rows=$(server_processes) || process_unknown=1
    while read -r server_pid uid; do
        [[ -n "$uid" ]] || continue
        server_uids+="$uid "
    done <<< "$rows"
    read -r server_pid uid <<< "$rows"
    local -a seen=() seen_directories=() candidates=() targets=()
    local process_files="" automatic=0 paths="" resolved=""
    args=$(server_arguments) || process_unknown=1
    if [[ "${server_uids% }" == *" "* ]]; then process_unknown=1; fi
    while IFS= read -r entry; do
        case "$entry" in
            F*) process_files+=" ${entry#F}" ;;
            D*) if [[ -n "$process_data" && ! "$process_data" -ef "${entry#D}" ]]; then process_unknown=1; fi
                process_data="${entry#D}"; process_data="${process_data%/}"
                [[ "$process_data" == /* ]] || process_unknown=1 ;;
            N) no_defaults=1 ;;
        esac
    done <<< "$args"
    find_option_files
    local result="MANUAL" status="수동진단"
    local summary="실행 중인 MySQL이 읽는 최상위 옵션 파일의 절대 경로를 지정하세요."
    if [[ $# == 0 && -n "${CIIP_MYSQL_CONFIG:-}" ]]; then
        set -- "$CIIP_MYSQL_CONFIG"
    fi
    if (( ! $# )); then
        for path in "${candidates[@]}"; do
            [[ -e "$path" || -L "$path" ]] || continue
            for resolved in ${targets[@]+"${targets[@]}"}; do
                [[ ! "$path" -ef "$resolved" ]] || continue 2
            done
            resolve_option_file "$path"
            targets+=("$resolved")
        done
        if (( ${#targets[@]} )); then automatic=1; set -- "${targets[@]}"; fi
    fi
    for path in "$@"; do
        inspect_config "$path" 0
    done
    if (( no_defaults )); then config_data=""; data_conflict=0; fi
    inspect_server_data
    if (( exposed )); then
        result="VULNERABLE"
        status="취약"
        summary="옵션 파일, 데이터 경로 또는 redo 로그에서 허용되지 않은 수정 권한을 확인했습니다."
    elif (( automatic && checked )) && [[ -z "$server_uids" ]]; then
        summary="실행 중인 MySQL을 찾지 못해 표준 위치의 옵션 파일만 확인했습니다. 서버가 읽는 옵션 파일을 확인하세요."
    elif (( checked && ! incomplete )) && dbms_process_view_restricted; then
        summary="다른 계정의 프로세스를 볼 수 없어 서버 계정의 옵션 파일 존재 여부를 확인하지 못했습니다."
    elif (( checked && ! incomplete )) && has_uninspected_option_file; then
        summary="지정한 파일 외에 서버가 읽을 수 있는 옵션 파일이 있습니다. 해당 파일도 지정해 확인하세요."
    elif (( checked && ! incomplete )); then
        result="GOOD"
        status="양호"
        summary="옵션 파일, 포함 경로, 데이터 디렉터리와 redo 로그의 소유자 및 권한이 가이드 기준에 부합합니다."
    elif (( $# )); then
        summary="옵션 파일, 데이터 디렉터리와 redo 로그의 경로, 권한 및 소유자를 확인하세요."
    fi
    local facts="- 확인한 파일: ${checked}개"$'\n'"- 허용 권한 초과: ${exposed}건"$'\n'"- 확인 필요: ${incomplete}건"
    if ! command -v ps >/dev/null 2>&1; then facts+=$'\n- ps: 명령 없음'; fi
    if (( ! $# )); then facts+=$'\n- 옵션 파일: 경로 미지정, 표준 위치에서 찾지 못함'; fi
    if (( automatic )); then facts+=$'\n- 확인 대상: 표준 위치와 실행 인자에서 찾은 옵션 파일'; fi
    facts+=$paths
    if (( include_unknown || ! checked )); then
        facts+=$'\n- 포함 지시자: 확인 불가'
    elif (( include_found )); then
        facts+=$'\n- 포함 지시자: 있음'
    else
        facts+=$'\n- 포함 지시자: 없음'
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "$facts" "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

source "$SCRIPT_DIR/lib/local_host.sh" || exit 1
catalog_require_server_host "${DB_HOST:-localhost}" "주요 파일 및 상위 디렉터리의 소유자·권한과 ACL"

diagnose "$@"
