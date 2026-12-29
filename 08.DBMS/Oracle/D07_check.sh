#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : root 권한으로 서비스 구동 제한
# @Description : 서비스 구동 시 root 계정 또는 root 권한으로 구동되는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

# Read-only effective UID inspection for local DBMS daemons.

# Re-read argv[0], task state and effective UID in the same process directory.
resolve_linux_process() (
    local pid="$1" comm="$2" title
    [[ "$pid" =~ ^[0-9]+$ ]] && cd -- "/proc/$pid" || return 1
    local read_rc=0 title_file
    IFS= read -r -d '' title <cmdline || read_rc=$?
    if [[ -n "${CIIP_COMMAND_LOG:-}" ]]; then
        title_file="$CIIP_COMMAND_LOG.argv.$pid"
        (umask 077; printf '%s' "${title:-}" > "$title_file") || command_log_failed
        command_raw "cd -- $(command_quote "$PWD") && IFS= read -r -d '' title <cmdline" "$title_file" "$read_rc"
        rm -f -- "$title_file" || :
    fi
    (( read_rc == 0 )) || return 1
    [[ "$title" =~ ^(ora|db)_(pmon|smon|lgwr)_([[:alnum:]_]+)[[:space:]]*$ ]] || return 1
    title="$(LC_ALL=C tr '[:upper:]' '[:lower:]' <<< "ora_${BASH_REMATCH[2]}_${BASH_REMATCH[3]}")"
    [[ "${title:0:15}" == "$comm" ]] || return 1
    ciip_exec_with_display "cd -- $(command_quote "/proc/$pid") && " "" awk -v title="$title" -v comm="$comm" '
        $1 == "Name:" { name=$2 }
        $1 == "State:" { state=$2 }
        $1 == "Uid:" { uid=$3 }
        END {
            if (tolower(name) != comm || uid !~ /^[0-9]+$/ || state == "") exit 1
            print uid, state, title
        }
    ' status
)

collect_dbms_processes() {
    local status_file pid
    for status_file in /proc/[0-9]*/status; do
        [[ -r "$status_file" ]] || continue
        pid="${status_file%/status}"
        command_value awk -v pid="${pid##*/}" '
            $1 == "Name:" { name = $2 }
            $1 == "State:" { state = $2 }
            $1 == "Uid:" { uid = $3 }
            END {
                if (name ~ /^(ora_(pmon|smon|lgwr)_|tnslsnr$)/)
                    print (uid == "" ? "unknown" : uid), (state == "" ? "?" : state), name, pid
            }
        ' "$status_file" 2>/dev/null || continue
    done
}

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
    local daemon pid resolved linux=0
    [[ "$(command_exec uname -s)" != Linux ]] || linux=1
    local processes uid state command
    local root_found=0 unresolved=0 observed=0 evidence=""
    local result="MANUAL" status="수동진단"
    local summary="현재 프로세스 범위에서 ${platform} 데몬의 실행 계정을 확인할 수 없습니다. 서비스가 실행 중인 호스트 또는 컨테이너에서 다시 확인하세요."

    if ! processes="$(command_exec LC_ALL=C ps -e -o uid= -o stat= -o comm= -o pid= 2>/dev/null)"; then
        processes="$(collect_dbms_processes)"
    fi
    processes="$(LC_ALL=C awk '{print $1, $2, tolower($3), $4}' <<<"$processes")"
    if [[ -n "$processes" ]]; then
        local listener_root=0
        while read -r uid state command pid; do
            [[ "$state" == [ZXx]* ]] && continue
            command="${command##*/}"
            if [[ "$command" == tnslsnr ]]; then
                evidence+="- 공용 리스너 tnslsnr: effective UID ${uid} (SID 소속 미확인)"$'\n'
                [[ "$uid" != 0 ]] || listener_root=1
                continue
            fi
            for daemon in "$@"; do
                if (( linux && ${#command} == 15 )) && [[ "$command" == "${daemon:0:15}" ]]; then
                    if ! resolved="$(resolve_linux_process "$pid" "$command" 2>/dev/null)"; then
                        unresolved=1
                        evidence+="- ${command}: 전체 인스턴스 이름 또는 실행 계정 확인 불가"$'\n'
                        break
                    fi
                    read -r uid state command <<< "$resolved"
                fi
                [[ "$state" == [ZXx]* ]] && break
                [[ "$command" == "$daemon" ]] || continue
                if [[ ! "$uid" =~ ^[0-9]{1,10}$ || "$state" != [[:alpha:]]* ]]; then
                    unresolved=1
                    break
                fi
                observed=1
                if [[ "$daemon" == "$required" ]]; then
                    required_observed=1
                fi
                evidence+="- ${daemon}: effective UID ${uid}"$'\n'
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
        elif (( listener_root )); then
            summary="root로 실행 중인 tnslsnr가 있습니다. 대상 DB의 리스너인지 확인하세요."
        elif (( observed && ! unresolved )) && dbms_process_view_restricted; then
            summary="다른 계정의 프로세스를 볼 수 없는 /proc 환경입니다. 전체 프로세스를 볼 수 있는 권한으로 다시 확인하세요."
        elif (( observed && ! unresolved )) && [[ -z "$required" || "$required_observed" == 1 ]]; then
            result="GOOD"
            status="양호"
            summary="대상 ${platform} 인스턴스의 PMON과 확인된 SMON·LGWR의 유효 UID가 모두 0이 아닙니다."
        fi
    fi

    evidence="${evidence%$'\n'}"
    evidence="${evidence:-- Oracle 데몬 실행 계정: 확인 불가}"
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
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

oracle_require_local_host

# 대상 인스턴스가 구동 중인 호스트 또는 컨테이너에서 실행합니다.
sid="${ORACLE_SID:-}"
if [[ "$sid" =~ ^[[:alnum:]_]+$ ]]; then
    sid="$(LC_ALL=C tr '[:upper:]' '[:lower:]' <<<"$sid")"
    pmon="ora_pmon_$sid"
    smon="ora_smon_$sid"
    lgwr="ora_lgwr_$sid"
    diagnose_dbms_service_account Oracle --require "$pmon" "$pmon" "$smon" "$lgwr"
else
    diagnose_dbms_service_account Oracle
fi
