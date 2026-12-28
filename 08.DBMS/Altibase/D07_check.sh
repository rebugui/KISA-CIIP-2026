#!/bin/bash
# @Last Updated: 2026-12-21
# @Severity: 중
# KISA CIIP 2026 | Altibase | D-07 | root 권한으로 서비스 구동 제한

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

source "$SCRIPT_DIR/lib/altibase.sh" || exit 1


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

    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "$evidence_source" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    return 0
}

# Identify the single IPv4 listener eligible to accept the local iSQL connection.
altibase_listener_inode() {
    local ipv4="$1" ipv6="$2" hex
    printf -v hex '%04X' "${CIIP_ALTIBASE_PORT:-20300}"
    command_ran "awk (LISTEN port ${CIIP_ALTIBASE_PORT:-20300}) $ipv4 $ipv6"
    LC_ALL=C awk -v port="$hex" '
        FNR == 1 { next }
        $4 == "0A" {
            split($2, addr, ":")
            if (addr[2] != port) next
            if (length(addr[1]) > 8) { ipv6=1; next }
            if (addr[1] == "00000000" || addr[1] == "0100007F") { count++; inode=$10 }
        }
        END { if (count != 1 || ipv6 || inode !~ /^[1-9][0-9]*$/) exit 1; print inode }
    ' "$ipv4" ${ipv6:+"$ipv6"}
}

altibase_server_executable() {
    local dir="$1" binary="$ALTIBASE_HOME/bin/altibase" interpreter guest inode
    [[ -f "$binary" && -x "$binary" ]] || return 1
    [[ "$dir/exe" -ef "$binary" ]] && return 0
    # Linux binfmt can expose the host QEMU interpreter as exe. Confirm its guest
    # argument and the kernel's live mapping of the selected server image.
    interpreter=$(readlink "$dir/exe") || return 1
    case "$interpreter" in /usr/bin/qemu-x86_64|/usr/bin/qemu-x86_64-static) ;; *) return 1 ;; esac
    { IFS= read -r -d '' interpreter && IFS= read -r -d '' guest; } < "$dir/cmdline" || return 1
    [[ "$guest" == /* && "$guest" -ef "$binary" ]] || return 1
    inode=$(stat -Lc '%i' "$binary") || return 1
    LC_ALL=C awk -v inode="$inode" -v image="$guest" '
        $3 ~ /^0+$/ && $5 == inode { sub(/^[^/]+/, ""); if ($0 == image) found=1 }
        END {exit !found}
    ' "$dir/maps"
}

altibase_listener_process() {
    local inode="$1" comm name dir descriptor target attributes found=""
    command_ran "/proc/*/comm, exe, cmdline, maps, fd, status (altibase)"
    for comm in /proc/[0-9]*/comm; do
        IFS= read -r name < "$comm" 2>/dev/null || continue
        [[ "$name" == altibase ]] || continue
        dir=${comm%/comm}
        altibase_server_executable "$dir" 2>/dev/null || continue
        for descriptor in "$dir"/fd/*; do
            target=$(readlink "$descriptor" 2>/dev/null) || continue
            [[ "$target" == "socket:[$inode]" ]] || continue
            attributes=$(LC_ALL=C awk '$1=="State:" {state=$2} $1=="Uid:" {uid=$3}
                END {if (state !~ /^[A-WY]$/ || uid !~ /^[0-9]+$/) exit 1; print uid}' "$dir/status") || return 1
            [[ -z "$found" ]] || return 1
            found="${dir##*/} $attributes"
            break
        done
    done
    [[ -n "$found" ]] && printf '%s\n' "$found"
}

altibase_scoped_account() {
    local ipv6="" before="" after="" owner="" again="" pid uid
    local verdict=MANUAL status=수동진단 evidence="" description="대상 DB 이름과 로컬 TCP 리스너를 소유한 서비스 프로세스의 유효 UID를 함께 확인해야 합니다."
    [[ ! -e /proc/net/tcp6 ]] || ipv6=/proc/net/tcp6
    if [[ -n "${CIIP_ALTIBASE_TARGET:-}" && -n "${ALTIBASE_HOME:-}" ]] &&
       before=$(altibase_listener_inode /proc/net/tcp "$ipv6" 2>/dev/null) && owner=$(altibase_listener_process "$before"); then
        # Recheck the listener and its owner across the authenticated database query.
        mkdir -p "$scratch/d07"
        rm -f "$scratch/d07/confirmed"
        altibase_auto_catalog "$scratch/d07" --live-scope
        if [[ -f "$scratch/d07/confirmed" ]] &&
           after=$(altibase_listener_inode /proc/net/tcp "$ipv6" 2>/dev/null) && [[ "$before" == "$after" ]] &&
           again=$(altibase_listener_process "$after") && [[ "$again" == "$owner" ]]; then
            read -r pid uid <<< "$owner"
            evidence="$(altibase_scope_marker); altibase PID $pid: effective UID $uid"
            if [[ "$uid" == 0 ]]; then
                verdict=VULNERABLE; status=취약; description="대상 DB의 TCP 리스너를 소유한 Altibase 서비스가 root로 실행 중입니다."
            else
                verdict=GOOD; status=양호; description="대상 DB의 TCP 리스너를 소유한 Altibase 서비스가 root 이외의 계정으로 실행 중입니다."
            fi
        fi
    fi
    altibase_capture "$ITEM_ID" "$ITEM_NAME" "$status" "$verdict" "$description" "$evidence" \
        "iSQL DB_NAME·PORT_NO·HOST_NAME 및 Linux TCP listener inode, /proc/PID/exe·fd·status" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
}

ITEM_ID="D-07"
ITEM_NAME="root 권한으로 서비스 구동 제한"
GUIDELINE_PURPOSE="root 권한을 제한적으로 사용함으로써 시스템의 손상, 데이터의 유출 및 변조 등을 차단하여 보안 위협을 방지하기 위함"
GUIDELINE_THREAT="root 권한으로 서비스를 구동할 경우 시스템 손상, 데이터 유출 및 변조, 감사 및 추적의 어려움 등으로 인해 서비스 공격의 표적이 될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우"
GUIDELINE_CRITERIA_BAD="DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우"
GUIDELINE_REMEDIATION="DBMS 구동 계정 변경"

altibase_check() {
    if [[ -n "${CIIP_ALTIBASE_TARGET:-}${CIIP_ALTIBASE_PORT:-}" ]]; then
        altibase_scoped_account
    else
        diagnose_dbms_service_account Altibase altibase
    fi
}
altibase_run "$@"
