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
# @Description : MySQL 옵션 파일과 포함 경로의 접근 권한 확인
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
    local name owner uid shown_owner
    ciip_display_name name "$1"
    paths+=$'\n'"- $name: 권한 ${2:-확인 불가}, $3"
    if [[ -n "$2" && -f "$1" ]]; then
        if owner=$(command_exec LC_ALL=C stat -c '%u %U' "$1" 2>/dev/null || command_exec LC_ALL=C stat -f '%u %Su' "$1" 2>/dev/null); then
            uid=${owner%% *}
            owner=${owner#* }
            if [[ -z "$owner" || "$owner" == UNKNOWN ]]; then owner="$uid"; fi
            ciip_display_name shown_owner "$owner"
        else
            shown_owner="확인 불가"
        fi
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
    local path="$1" depth="$2" line directive target mode child visited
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

diagnose() {
    local path checked=0 exposed=0 incomplete=0 server_uids=""
    local include_found=0 include_unknown=0
    server_uids=$(command_exec LC_ALL=C UNIX95=1 ps -e -o uid= -o comm= 2>/dev/null |
        awk '{ sub(/.*\//, "", $2) } $2 == "mysqld" || $2 == "mariadbd" { printf "%s ", $1 }') || server_uids=""
    local -a seen=() seen_directories=() candidates=() targets=()
    local process_files="" automatic=0 paths="" resolved=""
    process_files=$(command_exec LC_ALL=C UNIX95=1 ps -e -o args= 2>/dev/null |
        awk '{ name=$1; sub(/.*\//, "", name) } name == "mysqld" || name == "mariadbd" {
            for (i=2; i<=NF; i++) if ($i ~ /^--defaults-(extra-)?file=\//) { sub(/^[^=]*=/, "", $i); print $i } }') || process_files=""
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
    if (( exposed )); then
        result="VULNERABLE"
        status="취약"
        summary="옵션 파일에 그룹·기타 사용자의 수정 권한이 있거나 설정 경로에서 기타 사용자가 항목을 변경할 수 있습니다."
    elif (( automatic && checked && ! incomplete )) && [[ -z "$server_uids" ]]; then
        summary="실행 중인 MySQL을 찾지 못해 표준 위치의 옵션 파일만 확인했습니다. 서버가 읽는 옵션 파일을 확인하세요."
    elif (( checked && ! incomplete )) && dbms_process_view_restricted; then
        summary="다른 계정의 프로세스를 볼 수 없어 서버 계정의 옵션 파일 존재 여부를 확인하지 못했습니다."
    elif (( checked && ! incomplete )) && has_uninspected_option_file; then
        summary="지정한 파일 외에 서버가 읽을 수 있는 옵션 파일이 있습니다. 해당 파일도 지정해 확인하세요."
    elif (( checked && ! incomplete )); then
        result="GOOD"
        status="양호"
        summary="확인된 옵션 파일과 포함 경로의 소유자 및 권한이 가이드 기준에 부합합니다."
    elif (( $# )); then
        summary="옵션 파일과 포함 경로 및 그 상위 디렉터리의 권한, 확장 ACL 및 소유자를 확인하세요."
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
