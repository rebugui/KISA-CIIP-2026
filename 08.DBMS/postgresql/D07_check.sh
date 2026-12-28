#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : root 권한으로 서비스 구동 제한
# @Description : 과도한 권한 부여 방지 및 최소 권한 원칙 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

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


# Debian and other versioned installations may expose psql but omit server tools
# from PATH. Only discover a sibling of the verified running postmaster on Linux.
postgresql_control_tool() {
    if command -v pg_controldata >/dev/null 2>&1; then
        printf '%s\n' pg_controldata
        return 0
    fi
    local proc="/proc/$1/exe" binary dir tool path metadata mode
    command_ran "readlink $proc"
    binary=$(readlink "$proc" 2>/dev/null) || return 1
    [[ "$binary" == /* && ! "$binary" =~ [[:cntrl:]] && "$binary" -ef "$proc" ]] || return 1
    case "${binary##*/}" in postgres|postmaster) ;; *) return 1 ;; esac
    dir=${binary%/*}
    tool="$dir/pg_controldata"
    [[ -f "$tool" && -x "$tool" ]] || return 1

    local -a paths=("$binary" "$tool" /)
    while [[ -n "$dir" ]]; do
        paths+=("$dir")
        dir=${dir%/*}
    done
    for path in "${paths[@]}"; do
        [[ ! -L "$path" ]] || return 1
        command_ran "stat -c '%u %a' -- $path"
        metadata=$(stat -c '%u %a' -- "$path" 2>/dev/null) || return 1
        [[ "$metadata" =~ ^0[[:space:]]([0-7]{1,4})$ ]] || return 1
        mode=${BASH_REMATCH[1]}
        (( (8#$mode & 0022) == 0 )) || return 1
    done
    printf '%s\n' "$tool"
}

# Keep the psql backend alive while its local parent PID is observed. A saved
# catalog cannot attest the current process owner or the local PID namespace.
postgresql_instance_owner() {
    local host="${DB_HOST:-${PGHOST:-localhost}}" port="${DB_PORT:-5432}" database="${CIIP_POSTGRES_DATABASE:-postgres}"
    local output parent comm extra cluster db_hex data_dir start sql_port end
    local file pid pid_dir pid_time pid_port control tool owner state command
    [[ -z "${PGSERVICE:-}" && "$database" != *=* && "$database" != *://* ]] || return 1
    [[ -n "${DB_PORT:-}" || -z "${PGPORT:-}" || "$PGPORT" == "$port" ]] || return 1
    [[ -n "${CIIP_POSTGRES_DATABASE:-}" || -z "${PGDATABASE:-}" || "$PGDATABASE" == "$database" ]] || return 1
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || return 1
    command_ran "psql -XqAtw -h $host -p $port -d $database -U ${DB_ADMIN_USER:-${PGUSER:-postgres}} 표준입력: SELECT pg_backend_pid(); \\! ps -p <backend> -o ppid= -o comm=; SELECT system_identifier, current_database(), data_directory, pg_postmaster_start_time(), port FROM pg_control_system()"
    output=$(PGCONNECT_TIMEOUT=3 PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" command psql -XqAtw \
        -h "$host" -p "$port" -d "$database" -U "${DB_ADMIN_USER:-${PGUSER:-postgres}}" \
        -F $'\t' -v ON_ERROR_STOP=1 -v "expected_ip=${CIIP_POSTGRESQL_SERVER_ADDRESS:-}" 2>/dev/null <<'SQL'
BEGIN READ ONLY;
SET LOCAL statement_timeout = '4s';
SELECT pg_backend_pid() AS ciip_backend \gset
\setenv CIIP_D07_BACKEND :ciip_backend
\! LC_ALL=C ps -p "$CIIP_D07_BACKEND" -o ppid= -o comm= 2>/dev/null || LC_ALL=C awk '$1=="PPid:" {p=$2} $1=="Name:" {n=$2} END {if (!p || !n) exit 1; print p,n}' "/proc/$CIIP_D07_BACKEND/status"
SELECT system_identifier, encode(convert_to(current_database(), 'UTF8'), 'hex'),
       current_setting('data_directory'), floor(extract(epoch FROM pg_postmaster_start_time()))::bigint,
       current_setting('port'), 'END'
FROM pg_catalog.pg_control_system()
WHERE current_setting('data_directory') !~ '[[:cntrl:]]'
  AND (:'expected_ip' = '' OR inet_server_addr() = NULLIF(:'expected_ip','')::inet);
COMMIT;
SQL
    ) || return 1
    [[ "$output" == *$'\n'* && "${output#*$'\n'}" != *$'\n'* ]] || return 1
    read -r parent comm extra <<< "${output%%$'\n'*}"
    [[ "$parent" =~ ^[1-9][0-9]*$ && "$comm" =~ ^(postgres|postmaster)$ && -z "$extra" ]] || return 1
    IFS=$'\t' read -r cluster db_hex data_dir start sql_port end <<< "${output#*$'\n'}"
    [[ "$cluster" =~ ^[0-9]+$ && "$db_hex" == "$(pg_hex "$database")" && "$data_dir" == /* &&
       "$start" =~ ^[0-9]+$ && "$sql_port" == "$port" && "$end" == END ]] || return 1
    [[ -z "${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}" || "$cluster" == "$CIIP_POSTGRESQL_SYSTEM_IDENTIFIER" ]] || return 1
    [[ -z "${PGDATA:-}" || "$PGDATA" -ef "$data_dir" ]] || return 1

    file="$data_dir/postmaster.pid"
    [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
    command_ran "read $file"
    { IFS= read -r pid && IFS= read -r pid_dir && IFS= read -r pid_time && IFS= read -r pid_port; } < "$file" || return 1
    [[ "$pid" == "$parent" && "$pid_dir" -ef "$data_dir" && "$pid_port" == "$port" && "$pid_time" =~ ^[0-9]+$ ]] || return 1
    # The lock file is written shortly before pg_postmaster_start_time() is recorded.
    (( start >= pid_time && start - pid_time <= 10 )) || return 1
    tool=$(postgresql_control_tool "$pid") || return 1
    command_ran "$tool $data_dir"
    control=$(LC_ALL=C "$tool" "$data_dir" 2>/dev/null) || return 1
    [[ "$(awk -F: '$1=="Database system identifier" {gsub(/[[:space:]]/, "", $2); print $2}' <<< "$control")" == "$cluster" ]] || return 1
    command_ran "ps -p $pid -o uid= -o stat= -o comm="
    if ! output=$(LC_ALL=C ps -p "$pid" -o uid= -o stat= -o comm= 2>/dev/null); then
        command_ran "awk (Uid, State, Name) /proc/$pid/status"
        output=$(LC_ALL=C awk '$1=="Uid:" {uid=$3} $1=="State:" {state=$2} $1=="Name:" {name=$2}
            END {if (uid=="" || !state || !name) exit 1; print uid,state,name}' "/proc/$pid/status" 2>/dev/null) || return 1
    fi
    read -r owner state command extra <<< "$output"
    [[ "$owner" =~ ^[0-9]+$ && "$state" =~ ^[A-WY] && "$command" =~ ^(postgres|postmaster)$ && -z "$extra" ]] || return 1
    printf '%s\n' "cluster=$cluster, database=$database, port=$port, postmaster PID=$pid, effective UID=$owner"
}

diagnose_postgresql_instance_owner() {
    local evidence="" result=MANUAL status=수동진단
    local summary="실행 중인 대상 클러스터와 로컬 postmaster의 실행 계정을 함께 확인해야 합니다."
    if evidence=$(postgresql_instance_owner); then
        if [[ "$evidence" == *" effective UID=0" ]]; then
            result=VULNERABLE; status=취약; summary="대상 PostgreSQL 서비스가 root 계정으로 실행 중입니다."
        else
            result=GOOD; status=양호; summary="대상 PostgreSQL 서비스가 root 이외의 계정으로 실행 중입니다."
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "psql 읽기 전용 세션·백엔드 부모 PID, pg_controldata·postmaster.pid, ps 또는 /proc의 유효 UID" \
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
host="${DB_HOST:-${PGHOST:-localhost}}"
# A single Unix socket directory connects locally.
if [[ "$host" != /* || "$host" == *,* ]]; then
    catalog_require_server_host "$host" "DB 서비스 프로세스의 이름과 실제 실행 UID"
fi

if [[ -n "${PGHOSTADDR:-}" ]]; then
    catalog_require_server_host "$PGHOSTADDR" "DB 서비스 프로세스의 이름과 실제 실행 UID"
fi
if [[ -n "${DB_HOST:-}${DB_PORT:-}${PGHOST:-}${PGHOSTADDR:-}${PGPORT:-}${PGSERVICE:-}${PGDATABASE:-}${PGDATA:-}${CIIP_POSTGRES_DATABASE:-}${CIIP_POSTGRESQL_SYSTEM_IDENTIFIER:-}${CIIP_POSTGRESQL_SERVER_ADDRESS:-}" ]]; then
    diagnose_postgresql_instance_owner
else
    diagnose_dbms_service_account PostgreSQL postgres postmaster
fi
