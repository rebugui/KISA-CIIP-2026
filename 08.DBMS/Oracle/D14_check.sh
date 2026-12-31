#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : Oracle 주요 설정파일 및 비밀번호 파일 접근권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_critical_file_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH files AS (
    SELECT 'REDO' AS kind, member AS path FROM SYS.V_$LOGFILE
    UNION ALL
    SELECT 'DATA', name FROM SYS.V_$DATAFILE
    UNION ALL
    SELECT 'CONTROL', name FROM SYS.V_$CONTROLFILE
    UNION ALL
    SELECT 'PASSWORD', file_name FROM SYS.V_$PASSWORDFILE_INFO WHERE file_name IS NOT NULL
    UNION ALL
    SELECT 'SPFILE', value FROM SYS.V_$PARAMETER WHERE name = 'spfile' AND value IS NOT NULL
)
SELECT 'CIIP:D14:HOST:' || SYS_CONTEXT('USERENV', 'SERVER_HOST') || ':END' FROM SYS.DUAL
UNION ALL
SELECT 'CIIP:D14:COUNT:' || COUNT(*) || ':END' FROM files
UNION ALL
SELECT 'CIIP:D14:FILE:' || kind || ':' || path || ':END' FROM files;
ORACLE_SQL
}

# 11g에는 V$PASSWORDFILE_INFO가 없다. 11g일 때만 행을 내며 비밀번호 파일은 SID로 찾는다.
query_critical_file_inventory_11g() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH files AS (
    SELECT 'REDO' AS kind, member AS path FROM SYS.V_$LOGFILE
    UNION ALL
    SELECT 'DATA', name FROM SYS.V_$DATAFILE
    UNION ALL
    SELECT 'CONTROL', name FROM SYS.V_$CONTROLFILE
    UNION ALL
    SELECT 'SPFILE', value FROM SYS.V_$PARAMETER WHERE name = 'spfile' AND value IS NOT NULL
), legacy AS (
    SELECT instance_name FROM SYS.V_$INSTANCE WHERE version LIKE '11.%'
)
SELECT 'CIIP:D14:HOST:' || SYS_CONTEXT('USERENV', 'SERVER_HOST') || ':END' FROM legacy
UNION ALL
SELECT 'CIIP:D14:SID:' || instance_name || ':END' FROM legacy
UNION ALL
SELECT 'CIIP:D14:COUNT:' || COUNT(*) || ':END' FROM files
UNION ALL
SELECT 'CIIP:D14:FILE:' || kind || ':' || path || ':END' FROM files;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-14
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_critical_file_inventory
    exit 0
fi

# Inspect a path and its lexical and resolved parent directories.
# Caller provides the trusted Oracle owner, path list and counters.

ITEM_ID="D-14"
ITEM_NAME="데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음"
GUIDELINE_THREAT="데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우"
GUIDELINE_CRITERIA_BAD="주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우"
GUIDELINE_REMEDIATION="주요 설정 파일 및 디렉터리의 권한 설정 변경"

oracle_require_local_host

# 권한 때문에 보이지 않는 대상과 실제로 없는 대상을 구분한다.
missing_link_target() {
    local target parent
    target="$(readlink "$1")" && [[ -n "$target" ]] || return 1
    [[ "$target" == /* ]] || target="${1%/*}/$target"
    [[ ! -L "$target" ]] || return 1
    parent="${target%/*}"
    while [[ -n "$parent" && ! -e "$parent" && ! -L "$parent" ]]; do parent="${parent%/*}"; done
    [[ -d "${parent:-/}" && -x "${parent:-/}" ]]
}

diagnose() {
    local -a checked_paths=() path_state=()
    local catalog_checked=0
    local path_details=""
    local home="${ORACLE_HOME:-}" admin="${TNS_ADMIN:-}" oracle_owner=""
    local result="MANUAL" status="수동진단"
    local summary="Oracle 서버에서 설치 및 네트워크 설정 경로와 파일 권한을 확인하세요."
    local checked=0 writable=0 uncertain=0 other_home=""
    local output line kind path host expected="" seen=0 redo=0 data=0 control=0 password=0 spfile=0

    if [[ "$home" == /* && "$home" != / && -d "$home" ]]; then
        admin="${admin:-${home%/}/network/admin}"
        oracle_owner="$(command_exec stat -Lc '%u' -- "$home/bin/oracle" 2>/dev/null ||
                        command_exec stat -Lf '%u' "$home/bin/oracle" 2>/dev/null)" || oracle_owner=""
        for path in "$home/bin/oracle" "$home/bin" "$home/lib" "$home/dbs" "$admin" "$admin/listener.ora"; do
            check_path "$path"
        done
        [[ ! -e "$home/bin/lsnrctl" ]] || check_path "$home/bin/lsnrctl"
        # Other programs follow the same rule as bin/oracle, so list those that someone else could change.
        local -a others=(-perm -0002 -o -perm -0020)
        if [[ -n "$oracle_owner" ]]; then others+=(-o ! -user "$oracle_owner" ! -user 0); fi
        # 링크 자체의 모드 대신 check_path에서 실제 파일과 양쪽 상위 경로를 확인한다.
        if output="$(command_exec find "$home/bin/." ! -name . -prune \( -type l -o -type f \( "${others[@]}" \) \) -print 2>/dev/null)"; then
            while IFS= read -r path; do
                if [[ -L "$path" && -d "$path" ]]; then continue; fi
                # 기본 설치에도 대상이 없는 링크가 있다. 실행할 파일이 없으므로 표시만 한다.
                if [[ -L "$path" && ! -e "$path" ]] && missing_link_target "$path"; then
                    path_details+=$'\n'"- ${home%/}/bin/${path#"$home/bin/./"}: 링크 대상 없음 ($(readlink "$path"))"
                    continue
                fi
                if [[ -n "$path" ]]; then check_path "$home/bin/${path#"$home/bin/./"}"; fi
            done <<< "$output"
        else
            uncertain=$((uncertain + 1))
        fi
        # The running listener may read its parameter file from another directory.
        local listener="${CIIP_ORACLE_LISTENER:-LISTENER}" listener_file=""
        if [[ "$listener" =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$ ]] &&
           output="$(oracle_listener_status "$listener" 2>/dev/null)"; then
            listener_file="$(sed -n 's/^Listener Parameter File[[:blank:]][[:blank:]]*\(\/.*\)$/\1/p' <<< "$output")"
        fi
        if [[ -f "$listener_file" ]]; then
            check_path "$listener_file"
        else
            oracle_unverified_path "리스너 설정 파일" "$listener_file"
            uncertain=$((uncertain + 1))
        fi
        for path in "$admin"/*.ora "$home"/dbs/init*.ora; do
            if [[ -e "$path" || -L "$path" ]]; then
                check_path "$path"
            fi
        done
        host="$(oracle_local_hostname)" || host=""
        output=""
        if [[ -n "$host" ]] && ! { output="$(run_oracle_sql query_critical_file_inventory)" &&
             [[ "$output" == *CIIP:D14:HOST:* ]]; }; then
            output="$(run_oracle_sql query_critical_file_inventory_11g)" || output=""
        fi
        if [[ -n "$output" ]] &&
           [[ "$(awk '/^CIIP:D14:HOST:/{print}' <<< "$output")" == "CIIP:D14:HOST:${host}:END" ]]; then
            while IFS= read -r line; do
                if [[ "$line" =~ ^CIIP:D14:COUNT:([0-9]{1,9}):END$ && -z "$expected" ]]; then
                    expected="${BASH_REMATCH[1]}"
                elif [[ "$line" =~ ^CIIP:D14:FILE:(REDO|DATA|CONTROL|PASSWORD|SPFILE):(.+):END$ ]]; then
                    kind="${BASH_REMATCH[1]}"
                    path="${BASH_REMATCH[2]}"
                    seen=$((seen + 1))
                    case "$kind" in
                        REDO) redo=1 ;;
                        DATA) data=1 ;;
                        CONTROL) control=1 ;;
                        PASSWORD) password=1 ;;
                        SPFILE) spfile=1 ;;
                    esac
                    # A password file or SPFILE inside another Oracle home means ORACLE_HOME is not the connected one.
                    if [[ ( "$kind" == PASSWORD || "$kind" == SPFILE ) && "$path" == /*/dbs/* &&
                          -e "${path%/dbs/*}/bin/oracle" && ! "${path%/dbs/*}" -ef "$home" ]]; then
                        uncertain=$((uncertain + 1))
                        other_home="${path%/dbs/*}"
                    fi
                    if [[ -f "$path" ]]; then
                        check_path "$path" catalog
                    else
                        oracle_unverified_path "카탈로그 파일 ($kind)" "$path"
                        uncertain=$((uncertain + 1))
                    fi
                fi
            done <<< "$output"
            # 11g: 권한만 확인한다(내용은 읽지 않는다). 파일이 없거나 SID를 모르면 양호가 될 수 없다.
            if [[ "$output" =~ CIIP:D14:SID:([A-Za-z0-9_\$#]+):END ]]; then
                path="${home%/}/dbs/orapw${BASH_REMATCH[1]}"
                if [[ -f "$path" ]]; then
                    password=1
                    check_path "$path"
                else
                    oracle_unverified_path "암호 파일" "$path"
                    uncertain=$((uncertain + 1))
                fi
            fi
        fi
        if (( writable )); then
            result="VULNERABLE" status="취약"
            summary="Oracle 주요 파일 또는 관련 디렉터리에 모든 사용자 쓰기 권한이 있습니다."
        elif [[ "$expected" == "$seen" && -n "$oracle_owner" ]] &&
             (( redo && data && control && password && spfile && ! uncertain )); then
            result="GOOD" status="양호"
            summary="조회한 Oracle 주요 파일 및 관련 경로에 그룹·기타 사용자 쓰기 권한이 없습니다."
        else
            summary="주요 파일 목록, 경로 또는 소유자·그룹의 수정 권한을 추가로 확인하세요."
        fi
        if [[ -n "$other_home" ]]; then
            summary+=" 접속 DB의 파일이 다른 설치 홈(${other_home})에 있습니다. ORACLE_HOME(${home})을 접속 DB의 홈으로 지정해 확인하세요."
        fi
    fi
    local evidence="- 권한 조회 성공: ${checked}건"$'\n'"- 조회한 경로 중 공개 쓰기: ${writable}건"$'\n'"- 추가 확인: ${uncertain}건"$'\n'"- 카탈로그 수신: ${seen}행"$'\n'"- 확인한 카탈로그 파일: ${catalog_checked}개"
    if [[ "$home" != /* || "$home" == / || ! -d "$home" ]]; then
        evidence="- ORACLE_HOME: 유효한 설치 디렉터리 확인 불가"
        command_none "Oracle 설치 디렉터리 확인 불가"
    elif ! command -v lsnrctl >/dev/null 2>&1; then
        evidence+=$'\n- lsnrctl: 명령 없음'
    fi
    evidence+="$path_details"
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
