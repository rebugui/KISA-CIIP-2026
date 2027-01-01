#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : root 권한으로 서비스 구동 제한
# @Description : MySQL 서비스가 root 권한으로 실행되지 않도록 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

collect_dbms_processes() {
    local platform="$1" status_file
    shift
    for status_file in /proc/[0-9]*/status; do
        [[ -r "$status_file" ]] || continue
        command_value awk -v names=" $* " -v platform="$platform" '
            $1 == "Name:" && NF == 2 { name = (platform == "Oracle" ? tolower($2) : $2) }
            $1 == "State:" { state = $2 }
            $1 == "Uid:" { uid = $3 }
            END {
                if (name != "" && index(names, " " name " ") > 0)
                    print (uid == "" ? "unknown" : uid), (state == "" ? "?" : state), name
            }
        ' "$status_file" 2>/dev/null || continue
    done
}

# hidepid: other accounts' processes may be missing from the list.
dbms_process_view_restricted() {
    [[ "$OSTYPE" == linux* ]] && (( EUID != 0 )) && [[ -e /proc/self/status && ! -r /proc/1/status ]]
}

diagnose_dbms_service_account() {
    local catalog_local_processes=1
    local platform="$1"
    shift
    local required="" required_observed=0
    if [[ "${1:-}" == --require ]]; then
        required="$2"
        shift 2
    fi
    local daemon
    local processes uid state command
    local missing_ps=""
    local root_found=0 unresolved=0 observed=0 evidence=""
    local result="MANUAL" status="수동진단"
    local summary="현재 프로세스 범위에서 ${platform} 데몬의 실행 계정을 확인할 수 없습니다. 서비스가 실행 중인 호스트 또는 컨테이너에서 다시 확인하세요."

    if ! processes="$(command_exec LC_ALL=C ps -e -o uid= -o stat= -o comm= 2>/dev/null)"; then
        if ! command -v ps >/dev/null 2>&1; then missing_ps=$'\n- ps: 명령 없음'; fi
        processes="$(collect_dbms_processes "$platform" "$@")"
    fi
    if [[ "$platform" == Oracle ]]; then
        processes="$(LC_ALL=C awk '{print $1, $2, tolower($3)}' <<< "$processes")"
    fi

    if [[ -n "$processes" ]]; then
        while read -r uid state command; do
            [[ "$state" == [ZXx]* ]] && continue
            for daemon in "$@"; do
                [[ "${command##*/}" == "$daemon" ]] || continue
                if [[ ! "$uid" =~ ^[0-9]{1,10}$ || "$state" != [[:alpha:]]* ]]; then
                    unresolved=1
                    break
                fi
                observed=1
                if [[ "$daemon" == "$required" ]]; then
                    required_observed=1
                fi
                evidence+="- ${daemon} 유효 UID: ${uid}"$'\n'
                if [[ "$uid" -eq 0 ]]; then
                    root_found=1
                fi
                break
            done
        done <<< "$processes"

        if (( root_found )); then
            result="VULNERABLE"
            status="취약"
            summary="현재 프로세스 범위에 유효 UID가 0인 ${platform} 데몬이 있습니다."
        elif (( observed && ! unresolved )) && dbms_process_view_restricted; then
            summary="다른 계정의 프로세스를 볼 수 없는 /proc 환경입니다. 전체 프로세스를 볼 수 있는 권한으로 다시 확인하세요."
        elif (( observed && ! unresolved )) && [[ -z "$required" || "$required_observed" == 1 ]]; then
            result="GOOD"
            status="양호"
            summary="현재 프로세스 범위에서 확인된 ${platform} 데몬의 유효 UID가 모두 0이 아닙니다."
        fi
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if (( unresolved )); then
            evidence="- 대상 데몬: 확인 불가 (유효 UID 또는 프로세스 상태 조회 실패)"
        else
            evidence="- mysqld·mariadbd·mysqld-debug·mysqld.bin 유효 UID: 확인 불가 (조회 범위에서 실행 계정 미확인)"
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "${evidence%$'\n'}${missing_ps}" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


mysql_instance_owner() {
    local host="${DB_HOST:-localhost}" port="${DB_PORT:-3306}" socket="${MYSQL_UNIX_PORT:-}"
    local -a options=(--raw --skip-reconnect)
    local query rows uuid pid pid_file data_dir server_port server_socket end local_uuid owner tcp=0
    [[ -n "${DB_HOST:-}" || -z "${MYSQL_HOST:-}" || "$MYSQL_HOST" == localhost ]] || return 1
    [[ -n "${DB_PORT:-}" || -z "${MYSQL_TCP_PORT:-}" || "$MYSQL_TCP_PORT" == 3306 ]] || return 1
    if [[ -n "${DB_PORT:-}" || "$host" != localhost ]]; then
        [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
        tcp=1
        options+=(--protocol=TCP)
    else
        options+=(--protocol=SOCKET)
        if [[ -n "$socket" ]]; then
            [[ "$socket" == /* && -S "$socket" ]] || return 1
            options+=(--socket="$socket")
        fi
    fi
    query="SELECT LOWER(@@server_uuid),THREAD_OS_ID,@@pid_file,@@datadir,@@port,@@socket,'END'
           FROM performance_schema.threads
           WHERE NAME='thread/sql/main' AND @@version_compile_os LIKE 'Linux%'
           AND CONCAT(@@pid_file,@@datadir,@@socket) NOT REGEXP '[[:cntrl:]]'"
    rows=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" "${options[@]}" -e "$query" </dev/null 2>/dev/null) || return 1
    [[ -n "$rows" && "$rows" != *$'\n'* ]] || return 1
    IFS=$'\t' read -r uuid pid pid_file data_dir server_port server_socket end <<< "$rows"
    mysql_valid_uuid "$uuid" && [[ "$end" == END && "$pid" =~ ^[1-9][0-9]*$ &&
        "$data_dir" == /* && "$pid_file" == /* ]] || return 1
    if [[ -n "${CIIP_MYSQL_SERVER_UUID:-}" ]]; then
        [[ "$uuid" == "$(printf '%s' "$CIIP_MYSQL_SERVER_UUID" | tr 'A-F' 'a-f')" ]] || return 1
    fi
    if (( tcp )); then
        [[ "$server_port" == "$port" ]] || return 1
    elif [[ -n "$socket" ]]; then
        [[ "$socket" -ef "$server_socket" ]] || return 1
    fi
    [[ -f "$pid_file" && ! -L "$pid_file" && "$(command_exec cat "$pid_file" 2>/dev/null)" == "$pid" ]] || return 1
    [[ -f "$data_dir/auto.cnf" && ! -L "$data_dir/auto.cnf" ]] || return 1
    local_uuid=$(command_exec LC_ALL=C awk -F= '
        /^\[/ { auto=($0=="[auto]"); next }
        $1=="server-uuid" { if (!auto || NF!=2) bad=1; count++; uuid=tolower($2) }
        END { if (bad || count!=1) exit 1; print uuid }
    ' "$data_dir/auto.cnf" 2>/dev/null) || return 1
    [[ "$uuid" == "$local_uuid" ]] || return 1
    owner=$(command_exec LC_ALL=C awk -v pid="$pid" '
        $1=="Tgid:" { tgid=$2 } $1=="Name:" && NF==2 { name=$2 }
        $1=="State:" { state=$2 } $1=="Uid:" { uid=$3 }
        END { if (tgid!=pid || name!~/^(mysqld|mariadbd|mysqld-debug|mysqld[.]bin)$/ || state!~/^[A-WY]$/ || uid!~/^[0-9]+$/) exit 1; print uid }
    ' "/proc/$pid/status" 2>/dev/null) || return 1
    printf 'server_uuid=%s, mysqld PID=%s, effective UID=%s\n' "$uuid" "$pid" "$owner"
}

diagnose_mysql_instance_owner() {
    local evidence="" result=MANUAL status=수동진단
    local summary="대상 DB의 실제 연결, 서버 UUID, 로컬 서비스 PID와 유효 UID를 함께 확인해야 합니다."
    if evidence=$(mysql_instance_owner); then
        if [[ "$evidence" == *" effective UID=0" ]]; then
            result=VULNERABLE; status=취약; summary="대상 MySQL 서버가 root 계정으로 실행 중입니다."
        else
            result=GOOD; status=양호; summary="대상 MySQL 서버가 root 이외의 계정으로 실행 중입니다."
        fi
        evidence="- 대상 인스턴스: $evidence"
    else
        evidence="- 대상 인스턴스 실행 계정: 확인 불가 (연결 정보와 로컬 프로세스 대조 미완료)"
        if ! command -v mysql >/dev/null 2>&1; then evidence+=$'\n- mysql: 명령 없음'; fi
        if [[ ! -s "${CIIP_COMMAND_LOG:-}" && ! -s "${CIIP_COMMAND_LOG:-}.reason" ]]; then
            command_none "접속 대상 또는 소켓의 사전 조건 미충족"
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

ITEM_ID="D-07"
ITEM_NAME="root 권한으로 서비스 구동 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="root 권한을 제한적으로 사용함으로써 시스템의 손상, 데이터의 유출 및 변조 등을 차단하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="root 권한으로 서비스를 구동할 경우 시스템 손상, 데이터 유출 및 변조, 감사 및 추적의 어려움 등으로 인해 서비스 공격의 표적이 될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="DBMS 구동 계정 변경"

source "$SCRIPT_DIR/lib/local_host.sh" || exit 1
catalog_require_server_host "${DB_HOST:-localhost}" "DB 서비스 프로세스의 이름과 실제 실행 UID"

if [[ -n "${DB_HOST:-}${DB_PORT:-}${MYSQL_UNIX_PORT:-}${MYSQL_TCP_PORT:-}${MYSQL_HOST:-}${CIIP_MYSQL_SERVER_UUID:-}" ]]; then
    diagnose_mysql_instance_owner
else
    # All four names fit the Linux comm limit (15 bytes). Never match prefixes.
    diagnose_dbms_service_account MySQL mysqld mariadbd mysqld-debug mysqld.bin
fi
