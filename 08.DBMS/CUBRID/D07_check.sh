#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | CUBRID | D-07 | root 권한으로 서비스 구동 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/cubrid.sh" || exit 1


# Read-only effective UID inspection for local DBMS daemons.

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

    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "$evidence_source" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

# The local registry maps exact database names to server PIDs.
cubrid_target_pid() {
    local database=$1 home=${CUBRID:-} servers
    [[ "$home" == /* && "$home" != / && -x "$home/bin/cubrid" ]] || return 1
    command_ran "$home/bin/cubrid server status"
    servers=$(LC_ALL=C ciip_bounded_check 10 "$home/bin/cubrid" server status 2>/dev/null) || return 1
    LC_ALL=C awk -v target="$database" '
        /^[[:space:]]*$/ { next }
        /^[[:space:]]*@[[:space:]]+cubrid[[:space:]]+server[[:space:]]+status[[:space:]]*$/ { next }
        NF == 6 && $1 == "Server" && $3 == "(rel" && $4 ~ /^[^,]+,$/ &&
            $5 == "pid" && $6 ~ /^[1-9][0-9]*[)]$/ {
            pid=$6; sub(/[)]$/, "", pid)
            if (names["db:" $2]++ || pids[pid]++) bad=1
            if ("db:" $2 == "db:" target) matched=pid
            next
        }
        { bad=1 }
        END { if (bad || !matched) exit 1; print matched }
    ' <<< "$servers"
}

cubrid_server_argv_matches() {
    local directory=$1 database=$2 argument previous="" last=""
    while IFS= read -r -d '' argument; do
        previous=$last
        last=$argument
    done < "$directory/cmdline" 2>/dev/null || return 1
    [[ "${previous##*/}" == cub_server && "$last" == "$database" ]]
}

cubrid_scope_processes() {
    local directory key name
    command_ran "/proc/*/cmdline, stat (cub_server)"
    for directory in /proc/[0-9]*; do
        if ! { read -r key name < "$directory/status"; } 2>/dev/null; then
            [[ ! -d "$directory" ]] || printf '%s\n' '? ? ? ? unreadable'
            continue
        fi
        case "$name" in
            cub_server|cub_pl|cub_javasp|cub_master|cub_broker|cub_manager|cub_cas) ;;
            *) continue ;;
        esac
        awk -v pid="${directory##*/}" '
            $1 == "Name:" {name=$2}
            $1 == "State:" {state=$2}
            $1 == "PPid:" {parent=$2}
            $1 == "Uid:" {uid=$3}
            END { if (name && state && parent != "" && uid != "") print pid, parent, uid, state, name;
                  else print "? ? ? ? unreadable" }
        ' "$directory/status" 2>/dev/null || printf '%s\n' '? ? ? ? unreadable'
    done
}

diagnose_named_cubrid_account() {
    local requested=$1 database=${1%%@*} host=${1#*@} pid="" directory before after
    local evidence="" status="수동진단" result="MANUAL"
    local summary="대상 DB가 실행 중인 호스트에서 cubrid server status의 PID와 실제 cub_server 실행 계정을 대조하세요."
    local source="cubrid server status, 로컬 /proc의 서버 PID·실행 인수·부모 PID·유효 UID 대조"
    if [[ -z "$DBMS_TARGET" || "$requested" != "$DBMS_TARGET" ]]; then
        evidence="지정한 대상의 형식을 확인하세요."
    elif [[ "$requested" == *@* && "$host" != localhost && "$host" != 127.0.0.1 && "$host" != "$(uname -n)" ]]; then
        evidence="대상 DB $requested: 로컬 호스트로 확인할 수 없습니다."
    elif ! pid=$(cubrid_target_pid "$database"); then
        evidence="대상 DB $requested: 로컬 서버 상태 목록에서 유일한 대상 PID를 확인할 수 없습니다."
    else
        command_ran "awk /proc/$pid/status, /proc/self/mountinfo"
        directory="/proc/$pid"
        evidence="대상 DB $requested, 서버 상태 PID $pid"
        local snapshot state comm process_id parent uid
        local target_seen=0 root_owned=0 uncertain=0 other=0 shared=0 shared_root=0 pl=0
        if before=$(awk '$2 == "(cub_server)" && $22 ~ /^[0-9]+$/ {print $22}' "$directory/stat" 2>/dev/null) &&
           [[ -n "$before" ]] && cubrid_server_argv_matches "$directory" "$database" &&
           snapshot=$(cubrid_scope_processes); then
            if ! awk '
                $5 == "/proc" {
                    found=1
                    for (i=6; i<=NF; i++) {
                        n=split($i, options, ",")
                        for (j=1; j<=n; j++)
                            if (options[j] ~ /^hidepid=/ && options[j] !~ /^hidepid=(0|off)$/) hidden=1
                    }
                }
                END {exit !found || hidden}
            ' /proc/self/mountinfo 2>/dev/null; then
                uncertain=1
                evidence+=$'\n'"현재 /proc의 호스트 프로세스 열거 범위 확인 필요"
            fi
            while read -r process_id parent uid state comm; do
                [[ "$state" != [ZXx]* ]] || continue
                case "${comm##*/}" in
                    unreadable) uncertain=1; continue ;;
                    cub_server)
                        if [[ "$process_id" != "$pid" ]]; then other=$((other + 1)); continue; fi
                        target_seen=1 ;;
                    cub_pl)
                        if [[ "$parent" != "$pid" ]]; then continue; fi
                        pl=$((pl + 1)) ;;
                    cub_javasp|cub_master|cub_broker|cub_manager|cub_cas)
                        shared=$((shared + 1))
                        if [[ "$uid" == 0 ]]; then shared_root=$((shared_root + 1)); fi
                        [[ "$uid" =~ ^[0-9]+$ ]] || uncertain=1
                        continue ;;
                    *) continue ;;
                esac
                if [[ ! "$uid" =~ ^[0-9]+$ || ! "$state" =~ ^[[:alpha:]] ]]; then uncertain=1; continue; fi
                evidence+=$'\n'"${comm##*/} PID $process_id: effective UID $uid"
                [[ "$uid" != 0 ]] || root_owned=1
            done <<< "$snapshot"
            evidence+=$'\n'"대상 직속 cub_pl ${pl}개, 다른 cub_server ${other}개, 호스트 공용 구성요소 ${shared}개(UID 0: ${shared_root}개)"
            after=$(awk '$2 == "(cub_server)" {print $22}' "$directory/stat" 2>/dev/null) || after=""
            if [[ "$after" == "$before" && "$target_seen" == 1 ]]; then
                if (( root_owned )); then
                    result="VULNERABLE"; status="취약"
                    summary="지정한 CUBRID DB 서버 또는 직속 PL 프로세스가 유효 UID 0으로 실행됩니다."
                elif (( ! uncertain && ! shared_root )); then
                    result="GOOD"; status="양호"
                    summary="확인한 대상 DB 서버와 직속 PL 프로세스는 root가 아닌 계정으로 실행됩니다."
                else
                    summary="대상 DB의 실행 계정과 공용 CUBRID 구성요소의 UID 및 서비스 범위를 확인하세요."
                fi
            else
                evidence+=$'\n'"조회 중 서버 프로세스가 바뀌었거나 유효한 실행 상태를 확인하지 못했습니다."
            fi
        else
            evidence+=$'\n'"대상 서버의 프로세스 이름, 실행 인수 또는 UID 목록 조회 미완료"
        fi
    fi
    dbms_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" "$source" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
}

ITEM_ID="D-07"
ITEM_NAME="root 권한으로 서비스 구동 제한"
GUIDELINE_PURPOSE="root 권한을 제한적으로 사용함으로써 시스템의 손상, 데이터의 유출 및 변조 등을 차단하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="root 권한으로 서비스를 구동할 경우 시스템 손상, 데이터 유출 및 변조, 감사 및 추적의 어려움 등으로 인해 서비스 공격의 표적이 될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="DBMS 구동 계정 변경"

dbms_check() {
    if [[ -n "${CIIP_CUBRID_EVIDENCE_TARGET:-}" ]]; then
        diagnose_named_cubrid_account "$CIIP_CUBRID_EVIDENCE_TARGET"
        return
    fi
    diagnose_dbms_service_account CUBRID --require cub_server cub_master cub_broker cub_manager cub_server cub_cas cub_pl cub_javasp
}
dbms_run "$@"
