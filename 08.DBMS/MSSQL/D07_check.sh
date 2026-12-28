#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 중
# @Title       : root 권한으로 서비스 구동 제한
# @Description : 과도한 권한 부여 방지 및 최소 권한 원칙 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1

collect_dbms_processes() {
    local platform="$1" status_file
    shift
    command_ran "awk (Name, State, UID) /proc/*/status"
    for status_file in /proc/[0-9]*/status; do
        [[ -r "$status_file" ]] || continue
        awk -v names=" $* " -v platform="$platform" '
            $1 == "Name:" { name = (platform == "Oracle" ? tolower($2) : $2) }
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
    local platform="$1"
    shift
    local required="" required_observed=0
    if [[ "${1:-}" == --require ]]; then
        required="$2"
        shift 2
    fi
    local daemon
    local processes uid state command
    local evidence_source="ps -e -o uid= -o stat= -o comm="
    local root_found=0 unresolved=0 observed=0 evidence=""
    local result="MANUAL" status="수동진단"
    local summary="현재 프로세스 범위에서 ${platform} 데몬의 실행 계정을 확인할 수 없습니다. 서비스가 실행 중인 호스트 또는 컨테이너에서 다시 확인하세요."

    command_ran "ps -e -o uid= -o stat= -o comm="
    if ! processes="$(LC_ALL=C ps -e -o uid= -o stat= -o comm= 2>/dev/null)"; then
        evidence_source="Linux /proc process status (Name, State, effective UID)"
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
                evidence+="${daemon}: effective UID ${uid}"$'\n'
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

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "$evidence_source" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}


# Correlate the two ends of a single local TCP connection. Linux reports IPv4
# peers on dual-stack sockets as mapped IPv6 addresses in /proc/net/tcp6.
mssql_peer_inode() {
    LC_ALL=C awk -v client="$1" '
        function endpoint(address) {
            sub(/^0000000000000000FFFF0000/, "", address)
            return address
        }
        $4=="01" && $10~/^[1-9][0-9]*$/ {
            key=endpoint($2) " " endpoint($3)
            peer[key]=$10
            if ($10==client) reverse=endpoint($3) " " endpoint($2)
        }
        END { if (!reverse || !(reverse in peer) || peer[reverse]==client) exit 1; print peer[reverse] }
    ' "${@:2}"
}

mssql_endpoint_owner() (
    local host="$1" port="$2" fd client peer dir name holder exe attempt table
    local -a tables=()
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
    [[ "$host" != '[::1]' ]] || host=::1
    for table in /proc/net/tcp /proc/net/tcp6; do
        [[ ! -r "$table" ]] || tables+=("$table")
    done
    (( ${#tables[@]} )) || return 1

    # Leave the connection open without sending a login or any application data.
    command_ran "exec 9<>/dev/tcp/$host/$port"
    exec 9<>"/dev/tcp/$host/$port" || return 1
    command_ran "readlink /proc/self/fd/9"
    client="$(readlink /proc/self/fd/9)" || return 1
    [[ "$client" =~ ^socket:\[([0-9]+)\]$ ]] || return 1
    client="${BASH_REMATCH[1]}"
    command_ran "awk ${tables[*]} (접속 상대 소켓)"
    for attempt in 1 2 3 4 5; do
        if peer="$(mssql_peer_inode "$client" "${tables[@]}")"; then break; fi
        sleep 0.1
    done
    [[ -n "$peer" ]] || return 1

    command_ran "/proc/*/comm, exe, fd, status (sqlservr)"
    for dir in /proc/[0-9]*; do
        IFS= read -r name <"$dir/comm" 2>/dev/null && [[ "$name" == sqlservr ]] || continue
        # Pin the process directory while checking its socket, executable and UID.
        if holder="$(
            cd -- "$dir" || exit 1
            exe="$(readlink exe)" && [[ "${exe##*/}" == sqlservr ]] || exit 1
            fd="$(find fd -maxdepth 1 -lname "socket:\\[$peer\\]" -print -quit 2>/dev/null)"
            [[ -n "$fd" ]] && [[ "$(readlink "$fd")" == "socket:[$peer]" ]] || exit 1
            awk -v pid="${dir##*/}" '
                $1=="Name:" { name=$2 } $1=="Tgid:" { tgid=$2 }
                $1=="State:" { state=$2 } $1=="Uid:" { uid=$3 }
                END {
                    if (name!="sqlservr" || tgid!=pid || state!~/^[A-WY]$/ || uid!~/^[0-9]+$/) exit 1
                    print uid
                }
            ' status
        )"; then
            [[ "$(mssql_peer_inode "$client" "${tables[@]}")" == "$peer" ]] || return 1
            printf 'TCP %s, sqlservr PID %s, effective UID %s' "$port" "${dir##*/}" "$holder"
            return 0
        fi
    done
    return 1
)

diagnose_mssql_endpoint_owner() {
    local evidence result=MANUAL status=수동진단
    local summary="대상 포트의 TCP 연결을 수락한 SQL Server 프로세스와 유효 UID를 서버에서 확인하세요."
    source "$SCRIPT_DIR/lib/bounded_check.sh" || return 1
    export -f mssql_endpoint_owner mssql_peer_inode
    if evidence="$(ciip_bounded_check 8 bash -c 'mssql_endpoint_owner "$1" "$2"' _ "${DB_HOST:-localhost}" "${DB_PORT:-1433}" 2>/dev/null)"; then
        if [[ "$evidence" == *" effective UID 0" ]]; then
            result=VULNERABLE
            status=취약
            summary="대상 SQL Server가 root로 실행 중입니다."
        else
            result=GOOD
            status=양호
            summary="대상 SQL Server가 root 이외의 계정으로 실행 중입니다."
        fi
    else
        evidence="대상 ${DB_HOST:-localhost}:${DB_PORT:-1433}의 TCP 연결을 수락한 sqlservr 소켓·프로세스·유효 UID를 확인할 수 없습니다."
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "Linux /proc/net/tcp{,6}, 연결 양 끝의 소켓 inode, /proc/PID/fd·exe·status" \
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

if [[ -n "${DB_HOST:-}${DB_PORT:-}" ]]; then
    diagnose_mssql_endpoint_owner
else
    diagnose_dbms_service_account MSSQL sqlservr
fi
