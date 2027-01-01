#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : PostgreSQL의 주요 설정 파일 및 디렉터리 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

pg_item_query() {
    printf '%s\n' "SELECT 'D:' || current_setting('data_directory')
        UNION ALL
        SELECT DISTINCT 'F:' || path FROM (
            SELECT setting AS path FROM pg_catalog.pg_settings
            WHERE name IN ('config_file', 'hba_file', 'ident_file')
            UNION SELECT sourcefile FROM pg_catalog.pg_file_settings
        ) AS paths WHERE path IS NOT NULL
        UNION ALL
        SELECT 'H:' || setting FROM pg_catalog.pg_settings
        WHERE name IN ('hba_file', 'ident_file') AND setting IS NOT NULL
        UNION ALL
        SELECT CASE WHEN current_setting('logging_collector') = 'on'
            THEN 'L:' || current_setting('log_directory') ELSE 'L:' END;"
}

# Kept apart from the query above, so results submitted earlier still match it.
pg_log_directory_query() {
    printf '%s\n' "SELECT current_setting('log_directory')"
}

pg_auth_paths_query() {
    printf '%s\n' "SELECT DISTINCT kind || file_name FROM (VALUES ('F:'), ('H:')) AS kinds(kind), (
                            SELECT file_name FROM pg_catalog.pg_hba_file_rules
                            UNION SELECT file_name FROM pg_catalog.pg_ident_file_mappings
                        ) AS files WHERE file_name IS NOT NULL"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


read_mode() {
    local mode
    if ! mode=$(command_exec stat -Lc '%a' "$1" 2>/dev/null); then
        mode=$(command_exec stat -Lf '%Op' "$1" 2>/dev/null) || return 1
        mode=${mode: -4}
    fi
    [[ "$mode" =~ ^[0-7]{1,4}$ ]] || return 1
    printf '%s' "$mode"
}

# The server account creates postmaster.pid, so its owner is the account that runs the server.
read_server_uid() {
    local path
    for path in "$1/postmaster.pid" "$1"; do
        server_uid=$(command_exec stat -Lc '%u' "$path" 2>/dev/null || command_exec stat -Lf '%u' "$path" 2>/dev/null) || continue
        [[ ! "$server_uid" =~ ^[0-9]+$ ]] || return 0
    done
    server_uid=""
}

# root와 서버 실행 계정이 아닌 소유자는 파일을 고칠 수 있으므로 이름을 적고 확인을 요청한다.
inspect_owner() {
    local owner name
    if ! owner=$(command_exec stat -Lc '%u %U' "$1" 2>/dev/null || command_exec stat -Lf '%u %Su' "$1" 2>/dev/null) ||
       [[ ! "$owner" =~ ^[0-9]+\ . ]]; then
        details+=$'\n'"- 소유자 확인 필요: $display (소유자 조회 실패)"
    else
        [[ "${owner%% *}" != 0 && "${owner%% *}" != "$server_uid" ]] || return 0
        ciip_display_name name "${owner#* }"
        details+=$'\n'"- 소유자 확인 필요: $display (소유자 $name, UID ${owner%% *})"
    fi
    owners=$((owners + 1))
}

# The server writes its start time to postmaster.pid. The same value in the
# visible data directory means this host shares the server's file system.
same_filesystem() {
    local row started directory line
    row=$(PGPASSWORD="$DB_ADMIN_PASS" dbms_client_exec PGPASSWORD "" command psql -XAt -w -v ON_ERROR_STOP=1 \
        -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
        -c "SELECT floor(extract(epoch FROM pg_postmaster_start_time()))::bigint || ':' || current_setting('data_directory')" \
        </dev/null 2>/dev/null) || return 1
    started=${row%%:*} directory=${row#*:}
    [[ "$started" =~ ^[0-9]+$ && "$directory" == /* && -r "$directory/postmaster.pid" ]] || return 1
    line=$(command_exec sed -n 3p "$directory/postmaster.pid" 2>/dev/null) || return 1
    [[ "$line" =~ ^[0-9]+$ ]] && (( started - line <= 2 && line - started <= 2 ))
}

# Several settings can name the same folder, directly or through a link. Count it once.
count_folder() {
    local folder seen
    folder=$(cd -P -- "$1" 2>/dev/null && pwd -P) || folder=$1
    while [[ "$folder" == //* ]]; do folder=${folder#/}; done
    for seen in ${counted[@]+"${counted[@]}"}; do
        [[ "$folder" != "$seen" ]] || return 0
    done
    counted+=("$folder")
    unsafe=$((unsafe + 1))
}

inspect_ancestor_modes() {
    local parent="$1" physical seen mode display line
    if ! physical="$(cd -P -- "$parent" 2>/dev/null &&
        ciip_exec_with_display "cd -P -- $(command_quote "$parent") && " "" pwd -P)" || [[ "$physical" != "$parent" ]]; then
        ciip_display_name display "$parent"
        # An included folder and each file in it reach the same parent, so the same reason is shown once.
        line="- 상위 디렉터리 $display: 확인 불가 (실제 경로 미확인 또는 불일치)"
        [[ "$details"$'\n' == *$'\n'"$line"$'\n'* ]] || details+=$'\n'"$line"
        incomplete=1
        return 0
    fi
    while :; do
        for seen in ${checked_parents[@]+"${checked_parents[@]}"}; do
            [[ "$parent" != "$seen" ]] || return 0
        done
        checked_parents+=("$parent")
        ciip_display_name display "$parent"
        if mode="$(read_mode "$parent")"; then
            details+=$'\n'"- 상위 디렉터리 $display: $mode"
            parents=$((parents + 1))
            # Other users need both write and search access to change directory entries.
            if (( (8#$mode & 01003) == 0003 )); then count_folder "$parent"; fi
        else
            details+=$'\n'"- 상위 디렉터리 $display: 권한 확인 불가 (stat 실패 또는 형식 오류)"
            incomplete=1
        fi
        inspect_owner "$parent"
        [[ "$parent" != / ]] || return 0
        parent="${parent%/*}"
        parent="${parent:-/}"
    done
}

# The server lists only files that hold a setting or a rule, so an empty included
# file is found from the include lines. Targets are added to rows: F file, C folder that
# holds included files or could hold a missing optional file.
add_included_files() {
    # Comments may use another encoding, which would hide the line from grep and the patterns below.
    local LC_ALL=C file text extra line keyword value folder parent display status seen index=0
    # auth holds the files that the server reads like pg_hba.conf (H rows and what they include).
    local auth=$'\n' continues=1
    if [[ "$version" =~ ^[0-9]{5,6}$ ]] && (( 10#$version < 140000 )); then continues=0; fi
    local -a files=()
    while IFS= read -r line; do
        [[ "$line" != F:* ]] || files+=("${line#F:}")
        [[ "$line" != H:* ]] || auth+="${line#H:}"$'\n'
    done <<< "$rows"
    while (( index < ${#files[@]} )); do
        file=${files[index]}
        index=$((index + 1))
        [[ -f "$file" ]] || continue
        status=0
        text=$(command_exec LC_ALL=C grep -Ei "^[[:blank:]]*\"?include(_if_exists|_dir)?([[:blank:]=\"]|')" "$file" 2>/dev/null) || status=$?
        ciip_display_name display "$file"
        if (( status > 1 )); then
            details+=$'\n'"- 설정 파일 $display의 include 지시문: 확인 불가 (파일 읽기 실패)"
            incomplete=1
            continue
        fi
        # grep skips a file that holds a NUL byte.
        extra=$(tr -dc '\000' < "$file" 2>/dev/null | wc -c) || extra=1
        if (( extra )); then
            details+=$'\n'"- 설정 파일 $display의 include 지시문: 확인 불가 (NUL 문자 포함)"
            incomplete=1
            continue
        fi
        # Split the lines like the server does for authentication files. O: an include keyword that the
        # patterns below miss. A: a file named with @. Lines continue after \ since PostgreSQL 14.
        extra=$(LC_ALL=C awk -v continues="$continues" '
            function word_end() {
                if (!started) return
                words++
                if (words == 1 && word ~ /^include(_if_exists|_dir)?$/ && (joined || tolower(first) !~ known)) odd=1
                if (!quoted_first && word ~ /^@./) names[++count]=substr(word, 2)
                word=""; started=quoted_first=0
            }
            function read_line(text,   i, c, in_quote) {
                words=0
                for (i=1; i<=length(text); i++) {
                    c=substr(text, i, 1)
                    if (c == "\"") {
                        if (!started) quoted_first=1
                        started=1; in_quote=!in_quote
                    } else if (!in_quote && c == "#") break
                    else if (!in_quote && c ~ /[ \t\r,]/) word_end()
                    else { started=1; word=word c }
                }
                word_end()
            }
            BEGIN { known="^[ \t]*(\"include(_if_exists|_dir)?\"|include(_if_exists|_dir)?)[ \t=\"\047]" }
            {
                line=$0; sub(/\r$/, "", line)
                if (!joined) { first=line; whole="" }
                if (continues && line ~ /\\$/) { whole=whole substr(line, 1, length(line)-1); joined=1; next }
                read_line(whole line); joined=0; whole=""
            }
            END {
                if (joined) read_line(whole)
                if (odd) print "O:"
                for (i=1; i<=count; i++) print "A:" names[i]
            }
        ' "$file" 2>/dev/null) || extra=O:
        while IFS= read -r line; do
            if [[ "$line" == O:* ]]; then
                details+=$'\n'"- 설정 파일 $display의 include 지시문: 확인 불가 (해석하지 못한 표기)"
                incomplete=1
            elif [[ "$line" == A:* && "$auth" == *$'\n'"$file"$'\n'* ]]; then
                value=${line#A:}
                [[ "$value" == /* ]] || value="${file%/*}/$value"
                folder=${value%/*}
                folder=${folder:-/}
                if parent=$(cd -- "$folder" 2>/dev/null && pwd); then folder=$parent; fi
                value="${folder%/}/${value##*/}"
                [[ "$auth" != *$'\n'"$value"$'\n'* ]] || continue
                auth+="$value"$'\n'
                files+=("$value")
                rows+=$'\n'"F:$value"
                if [[ $'\n'"$rows"$'\n' != *$'\n'"C:$folder"$'\n'* ]]; then rows+=$'\n'"C:$folder"; fi
            fi
        done <<< "$extra"
        while IFS= read -r line; do
            # pg_hba.conf also accepts the keyword in double quotes.
            if [[ "$line" =~ ^[[:blank:]]*\"([A-Za-z_]+)\"(.*)$ ]]; then line="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"; fi
            [[ "$line" =~ ^[[:blank:]]*([A-Za-z_]+)[[:blank:]]*=?[[:blank:]]*(.*)$ ]] || continue
            keyword=${BASH_REMATCH[1]} value=${BASH_REMATCH[2]}
            if [[ "$value" =~ ^\'(([^\'\\]|\'\')+)\' ]]; then value=${BASH_REMATCH[1]//\'\'/\'}
            elif [[ "$value" =~ ^\"([^\"]+)\" || "$value" =~ ^([^[:space:]#\'\"]+)([[:space:]#]|$) ]]; then value=${BASH_REMATCH[1]}
            else
                details+=$'\n'"- 설정 파일 $display의 include 지시문: 확인 불가 (경로 형식 확인 필요)"
                incomplete=1
                continue
            fi
            [[ "$value" == /* ]] || value="${file%/*}/$value"
            if [[ "$keyword" == *_[Dd][Ii][Rr] ]]; then folder=$value; else folder=${value%/*}; fi
            folder=${folder:-/}
            if parent=$(cd -- "$folder" 2>/dev/null && pwd); then folder=$parent; fi
            if [[ "$keyword" == *_[Dd][Ii][Rr] ]]; then
                if [[ -d "$folder" && ! -r "$folder" ]]; then
                    ciip_display_name value "$folder"
                    details+=$'\n'"- 포함 폴더 $value: 확인 불가 (목록 조회 권한 없음)"
                    incomplete=1
                fi
                set -- "$folder"/*.conf
                if [[ ! -e "$1" && ! -L "$1" ]]; then shift; fi
            else
                set -- "${folder%/}/${value##*/}"
                # A missing optional file can still be created by the owner of its folder.
                if [[ "$keyword" == *_[Ee][Xx]* && ! -e "$1" && ! -L "$1" ]]; then
                    shift
                    while [[ ! -d "$folder" ]]; do
                        parent=${folder%/*}
                        parent=${parent:-/}
                        # Behind a dangling link or a closed folder the real location stays unknown.
                        if [[ -L "$folder" || ( -d "$parent" && ! -x "$parent" ) ]]; then
                            ciip_display_name value "$folder"
                            details+=$'\n'"- 포함 폴더 $value: 확인 불가 (끊어진 링크 또는 접근 권한 없음)"
                            incomplete=1
                            continue 2
                        fi
                        folder=$parent
                    done
                    if parent=$(cd -- "$folder" 2>/dev/null && pwd); then folder=$parent; fi
                fi
            fi
            if [[ $'\n'"$rows"$'\n' != *$'\n'"C:$folder"$'\n'* ]]; then rows+=$'\n'"C:$folder"; fi
            for value in "$@"; do
                for seen in "${files[@]}"; do
                    [[ "$value" != "$seen" ]] || continue 2
                done
                files+=("$value")
                rows+=$'\n'"F:$value"
                [[ "$auth" != *$'\n'"$file"$'\n'* ]] || auth+="$value"$'\n'
            done
        done <<< "$text"
    done
}

# logging_collector가 꺼져 있어도 log_directory 폴더가 남아 있으면 권한을 본다.
# 데이터 디렉터리 밖의 폴더는 PostgreSQL이 쓰는 것인지 알 수 없어 수동진단으로 둔다.
inspect_idle_log_directory() {
    local folder parent mode display physical base unsafe_before=$unsafe owners_before=$owners
    if ! folder="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
            -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
            -c "$(pg_log_directory_query)" </dev/null 2>/dev/null)" || [[ -z "$folder" || "$folder" =~ [[:cntrl:]] ]]; then
        details+=$'\n- 로그 디렉터리: 확인 불가 (logging_collector 꺼짐, log_directory 값 조회 실패)'
        incomplete=1
        return 0
    fi
    [[ "$folder" == /* ]] || folder="$data_directory/$folder"
    ciip_display_name display "$folder"
    if [[ ! -e "$folder" && ! -L "$folder" ]]; then
        parent=${folder%/*}
        while [[ ! -d "${parent:-/}" ]]; do parent=${parent%/*}; done
        if [[ -x "${parent:-/}" ]]; then
            details+=$'\n'"- 로그 디렉터리: 해당 없음 (logging_collector 꺼짐, $display 없음)"
        else
            details+=$'\n'"- 로그 디렉터리 $display: 확인 불가 (상위 디렉터리 접근 불가)"
            incomplete=1
        fi
        return 0
    fi
    if [[ -L "$folder" || ! -d "$folder" ]] || ! mode="$(read_mode "$folder")"; then
        details+=$'\n'"- 로그 디렉터리 $display: 확인 불가 (심볼릭 링크, 디렉터리 아님 또는 stat 실패)"
        incomplete=1
        return 0
    fi
    details+=$'\n'"- 로그 디렉터리 $display: $mode (logging_collector 꺼짐)"
    if (( (8#$mode & 0022) != 0 )); then unsafe=$((unsafe + 1)); fi
    inspect_owner "$folder"
    inspect_log_files "$folder"
    # 상대 경로의 .. 또는 중간 링크가 실제 위치를 바꿀 수 있다.
    if ! base=$(cd -P -- "$data_directory" 2>/dev/null && ciip_exec_with_display "cd -P -- $(command_quote "$data_directory") && " "" pwd -P) ||
       ! physical=$(cd -P -- "$folder" 2>/dev/null && ciip_exec_with_display "cd -P -- $(command_quote "$folder") && " "" pwd -P) ||
       [[ "$base" != /* || "$physical" != /* || "$physical" =~ [[:cntrl:]] || "$base" =~ [[:cntrl:]] ]]; then
        incomplete=1
        details+=$'\n- 로그 디렉터리 실제 위치: 확인 불가'
        unsafe=$unsafe_before owners=$owners_before
    elif [[ "$physical" != "$base" && "$physical" != "$base"/* ]]; then
        ciip_display_name display "$physical"
        details+=$'\n'"- 로그 디렉터리 실제 위치: $display (데이터 디렉터리 밖)"
        if (( unsafe > unsafe_before || owners > owners_before )); then outside=1; fi
        unsafe=$unsafe_before owners=$owners_before
    elif [[ "$physical" != "$folder" ]]; then
        ciip_display_name display "$physical"
        details+=$'\n'"- 로그 디렉터리 실제 위치: $display (데이터 디렉터리 안)"
    fi
}

# 점검을 실행한 계정이 서버 계정과 다르면 그 계정의 psql 히스토리도 본다.
inspect_own_history() {
    local file="${HOME:-}/.psql_history" mode display uid
    [[ "$EUID" != "$server_uid" ]] || return 0
    if [[ "${HOME:-}" != /* ]]; then
        details+=$'\n- 점검 계정 psql 히스토리: 확인 불가 (홈 경로 미확인)'
        incomplete=1
        return 0
    fi
    ciip_display_name display "$file"
    if [[ -c "$file" && "$file" -ef /dev/null ]]; then
        details+=$'\n'"- 점검 계정 psql 히스토리 $display: 기록하지 않음 (/dev/null에 연결)"
    elif [[ ! -e "$file" && ! -L "$file" ]] &&
         { [[ -d "$HOME" && -x "$HOME" ]] || [[ ! -e "$HOME" && ! -L "$HOME" && -x "${HOME%/*}/" ]]; }; then
        details+=$'\n'"- 점검 계정 psql 히스토리 $display: 파일 없음"
    elif [[ -f "$file" ]] && mode=$(read_mode "$file") &&
         uid=$(command_exec stat -Lc '%u' "$file" 2>/dev/null || command_exec stat -Lf '%u' "$file" 2>/dev/null) &&
         [[ "$uid" =~ ^[0-9]+$ ]]; then
        details+=$'\n'"- 점검 계정 psql 히스토리 $display: $mode"
        if [[ "$uid" != "$EUID" ]]; then own_history=1; details+=" (다른 사용자 소유, UID $uid)"
        elif (( (8#$mode & 0022) != 0 )); then own_history=1; details+=" (다른 사용자가 수정 가능)"
        elif (( (8#$mode & 0177) != 0 )); then details+=" (권고 600보다 넓음)"; fi
    else
        details+=$'\n'"- 점검 계정 psql 히스토리 $display: 확인 불가 (경로·권한·소유자)"
        incomplete=1
    fi
}

# The guide also lists the log files and the .psql_history of the server account.
inspect_log_files() {
    local name row display
    local -a other=(! -user 0)
    if [[ -n "$server_uid" ]]; then other+=(! -user "$server_uid"); fi
    if ! row=$(command_exec find -L "$1" -type f "${other[@]}" -print 2>/dev/null); then
        details+=$'\n- 로그 파일 소유자: 확인 불가 (목록 조회 실패)'
        incomplete=1
    elif [[ -n "$row" ]]; then
        while IFS= read -r name; do
            ciip_display_name display "$name"
            inspect_owner "$name"
        done <<< "$row"
    fi
    if ! row=$(command_exec find -L "$1" -type f -perm -004 ! -perm -020 ! -perm -002 -print 2>/dev/null); then
        details+=$'\n- 로그 파일 읽기 권한: 확인 불가'
        incomplete=1
    elif [[ -n "$row" ]]; then
        local readable permissions shown=0
        while IFS= read -r readable; do
            shown=$((shown + 1))
            if (( shown > 20 )); then continue; fi
            ciip_display_name name "$readable"
            if permissions=$(read_mode "$readable"); then
                details+=$'\n'"- 로그 파일 $name: $permissions (권고 640보다 넓음)"
            else
                details+=$'\n'"- 로그 파일 $name: 권한 확인 불가"
                incomplete=1
            fi
        done <<< "$row"
        if (( shown > 20 )); then details+=$'\n'"- 640보다 넓은 로그 파일: 총 ${shown}개, 앞 20개 표시"; fi
    fi
    if ! row=$(command_exec find -L "$1" -type f \( -perm -020 -o -perm -002 \) -print 2>/dev/null); then
        details+=$'\n- 로그 파일: 확인 불가 (목록 조회 실패)'
        incomplete=1
        return 0
    fi
    if [[ -z "$row" ]]; then details+=$'\n- 로그 파일: 그룹·기타 사용자가 수정할 수 있는 파일 없음'; return 0; fi
    while IFS= read -r row; do
        ciip_display_name name "$row"
        details+=$'\n'"- 로그 파일 $name: $(read_mode "$row" || printf '권한 확인 불가')"
        unsafe=$((unsafe + 1))
    done <<< "$row"
}

inspect_history() {
    local uid home mode display
    uid=$(command_exec ls -nd "$1" 2>/dev/null) || uid=""
    uid=$(LC_ALL=C awk 'NR == 1 && $3 ~ /^[0-9]+$/ { print $3 }' <<< "$uid")
    if [[ -n "$uid" ]] && command -v getent >/dev/null 2>&1; then home=$(command_exec getent passwd "$uid" 2>/dev/null) || home=""
    else home=$(PG_UID="$uid" LC_ALL=C awk -F: '$3 == ENVIRON["PG_UID"]' /etc/passwd 2>/dev/null) || home=""
    fi
    home=$(LC_ALL=C awk -F: 'NF >= 7 && $6 ~ /^\// { print $6; exit }' <<< "$home")
    if [[ -z "$uid" || -z "$home" ]]; then
        details+=$'\n- psql 히스토리: 확인 불가 (서버 계정의 홈 디렉터리 미확인)'
        incomplete=1
        return 0
    fi
    home="${home%/}/.psql_history"
    ciip_display_name display "$home"
    if [[ -c "$home" && "$home" -ef /dev/null ]]; then
        details+=$'\n'"- psql 히스토리 $display: 기록하지 않음 (/dev/null에 연결)"
    elif mode=$(read_mode "$home"); then
        details+=$'\n'"- psql 히스토리 $display: $mode"
        if (( (8#$mode & 0177) != 0 && (8#$mode & 0022) == 0 )); then details+=" (권고 600보다 넓음)"; fi
        if (( (8#$mode & 0022) != 0 )); then unsafe=$((unsafe + 1)); fi
        inspect_owner "$home"
    elif [[ -x "${home%/*}" || ! -e "${home%/*}" ]]; then
        details+=$'\n'"- psql 히스토리 $display: 파일 없음"
    else
        details+=$'\n'"- psql 히스토리 $display: 확인 불가 (홈 디렉터리 접근 불가)"
        incomplete=1
    fi
}

diagnose() {
    local diagnosis_result="MANUAL" status="수동진단"
    local inspection_summary="점검하는 호스트가 대상 서버의 파일시스템을 쓰는지 확인하지 못했습니다. DB 서버에서 root나 서버 계정으로 실행하세요. 이미 확인했다면 CIIP_POSTGRES_LOCAL_FILESYSTEM=1을 지정하세요."
    local command_result="- 대상 서버와 동일한 파일시스템 사용 여부: 미확인" command_executed=""
    local rows version auth_rows path mode kind parent display details=""
    local -a checked_parents=() counted=()
    local idle_log=0
    local scope="설정 파일" files=0 directories=0 parents=0 unsafe=0 incomplete=0 logs=0 owners=0 outside=0 own_history=0 server_uid="" data_directory="" same="${CIIP_POSTGRES_LOCAL_FILESYSTEM:-}"
    local inventory="$(pg_item_query)"

    if [[ -z "$same" ]] && ! pg_has_submission && check_postgresql_tools && prompt_postgresql_connection && same_filesystem; then
        same=1
    fi
    if [[ "$same" == 1 ]]; then
        command_result="- 활성 설정 파일 목록: 확인 불가"
        inspection_summary="서버의 활성 설정 파일 목록을 조회할 수 없습니다."
        if check_postgresql_tools && prompt_postgresql_connection && require_target_filesystem &&
            rows="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c "$inventory" 2>/dev/null)" && [[ -n "$rows" ]]; then
            if ! version="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                -c "$(pg_version_number_query)" </dev/null 2>/dev/null)" ||
                [[ ! "$version" =~ ^[0-9]{5,6}$ ]]; then
                details+=$'\n- 인증 설정 경로 범위: 확인 불가 (서버 버전 미확인)'
                incomplete=1
            elif (( 10#$version >= 160000 )); then
                if auth_rows="$(PGPASSWORD="$DB_ADMIN_PASS" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
                    -h "$DB_HOST" -p "$DB_PORT" -U "$DB_ADMIN_USER" -d postgres \
                    -c "$(pg_auth_paths_query)" </dev/null 2>/dev/null)"; then
                    rows="$(printf '%s\n%s\n' "$rows" "$auth_rows" | LC_ALL=C sort -u)"
                else
                    details+=$'\n- 인증 설정 경로: 확인 불가 (추가 경로 조회 실패)'
                    incomplete=1
                fi
            fi
            add_included_files
            while IFS= read -r path; do
                [[ -n "$path" ]] || continue
                kind="${path%%:*}"
                path="${path#*:}"
                [[ "$kind" != H ]] || continue
                if [[ "$kind" == C ]]; then
                    inspect_ancestor_modes "$path"
                    # Whoever can write here can add or replace a setting, so it is judged like the data directory.
                    scope="설정 파일, 포함 폴더"
                    if mode="$(read_mode "$path")"; then
                        ciip_display_name display "$path"
                        details+=$'\n'"- 포함 폴더 $display: $mode"
                        if (( (8#$mode & 0022) != 0 )); then count_folder "$path"; fi
                    fi
                    continue
                fi
                if [[ "$kind" == D ]]; then data_directory=${path%/}; read_server_uid "$data_directory"; fi
                if [[ "$kind" == L ]]; then
                    if [[ -z "$path" ]]; then
                        logs=1
                        idle_log=1
                        continue
                    fi
                    if [[ "$path" != /* ]]; then path="$data_directory/$path"; fi
                fi
                ciip_display_name display "$path"
                if [[ "$path" != /* || "$path" == / || -L "$path" || "$path" =~ [[:cntrl:]] ]]; then
                    details+=$'\n'"- 경로 $display: 확인 불가 (경로 형식 또는 심볼릭 링크)"
                    incomplete=1
                    continue
                elif ! mode="$(read_mode "$path")"; then
                    details+=$'\n'"- 경로 $display: 권한 확인 불가 (stat 실패 또는 형식 오류)"
                    incomplete=1
                    continue
                fi
                case "$kind" in
                    D)
                        details+=$'\n'"- 데이터 디렉터리 $display: $mode"
                        [[ -d "$path" ]] || { details+=" (디렉터리 유형 미확인)"; incomplete=1; continue; }
                        directories=$((directories + 1))
                        if (( (8#$mode & 0022) != 0 )); then count_folder "$path"; fi
                        ;;
                    L)
                        details+=$'\n'"- 로그 디렉터리 $display: $mode"
                        [[ -d "$path" ]] || { details+=" (디렉터리 유형 미확인)"; incomplete=1; continue; }
                        logs=1
                        if (( (8#$mode & 0022) != 0 )); then count_folder "$path"; fi
                        inspect_log_files "$path"
                        ;;
                    F)
                        details+=$'\n'"- 설정 파일 $display: $mode"
                        [[ -f "$path" ]] || { details+=" (일반 파일 유형 미확인)"; incomplete=1; continue; }
                        if (( (8#$mode & 0137) != 0 && (8#$mode & 0022) == 0 )); then details+=" (권고 640보다 넓음)"; fi
                        files=$((files + 1))
                        if (( (8#$mode & 0022) != 0 )); then unsafe=$((unsafe + 1)); fi
                        ;;
                    *) details+=$'\n'"- 경로 $display: $mode (유형 미확인)"; incomplete=1; continue ;;
                esac
                inspect_owner "$path"
                parent=${path%/*}
                inspect_ancestor_modes "${parent:-/}"
            done <<< "$rows"
            if (( idle_log )); then inspect_idle_log_directory; fi
            if (( directories )); then inspect_history "$data_directory"; fi
            inspect_own_history
            command_result="- 설정 파일: ${files}개"$'\n'"- 데이터 디렉터리: ${directories}개"
            command_result+=$'\n'"- 상위 디렉터리: ${parents}개"$'\n'"- 권한 초과: ${unsafe}개"
            if (( ! logs )); then
                details+=$'\n- 로그 디렉터리: 확인 불가'
                incomplete=1
            fi
            command_result+="$details"
            if (( incomplete )); then command_result+=$'\n- 확인 범위: 일부 경로 또는 권한 확인 불가'; fi
            if (( unsafe )); then
                diagnosis_result="VULNERABLE"
                status="취약"
                inspection_summary="$scope, 데이터 디렉터리, 로그, psql 히스토리 또는 상위 경로에 그룹·기타 사용자가 수정할 수 있는 항목이 있습니다."
            elif (( incomplete || files < 3 || directories != 1 )); then
                inspection_summary="$scope, 데이터 디렉터리, 로그, psql 히스토리 또는 상위 경로의 권한 일부를 확인할 수 없습니다."
            elif (( owners )); then
                inspection_summary="$scope, 데이터 디렉터리, 로그, psql 히스토리 또는 상위 경로의 소유자가 root나 서버 실행 계정이 아닙니다. 파일을 고칠 수 있는 일반 사용자 계정인지 확인하세요."
            elif (( outside )); then
                inspection_summary="logging_collector가 꺼져 있지만 데이터 디렉터리 밖의 로그 디렉터리나 파일을 다른 사용자가 고칠 수 있습니다. PostgreSQL이 사용하는 경로인지 확인하세요."
            elif (( own_history )); then
                inspection_summary="점검을 실행한 계정의 .psql_history를 다른 사용자가 고칠 수 있습니다. DB 관리에 쓰는 계정인지 확인하세요."
            else
                diagnosis_result="GOOD"
                status="양호"
                inspection_summary="활성 $scope, 데이터 디렉터리, 로그와 psql 히스토리에 그룹·기타 사용자의 수정 권한이 없습니다."
            fi
        elif ! pg_has_submission && ! command -v psql >/dev/null 2>&1; then
            command_none "psql 명령 없음"
        fi
    else
        command_none "대상 서버와 동일한 파일시스템인지 확인되지 않음"
    fi

    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$diagnosis_result" "$inspection_summary" \
        "$command_result" "$command_executed" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

source "$SCRIPT_DIR/lib/local_host.sh" || exit 1
require_target_filesystem() {
    local host="${PGHOSTADDR:-${DB_HOST:-${PGHOST:-localhost}}}"
    if [[ "$host" != /* || "$host" == *,* ]]; then
        catalog_require_server_host "$host" "주요 파일 및 상위 디렉터리의 소유자·권한과 ACL"
    fi
}
require_target_filesystem
diagnose
