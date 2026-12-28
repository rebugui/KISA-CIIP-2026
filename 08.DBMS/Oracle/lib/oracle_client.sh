#!/bin/bash
# Run an item query through the local SQL*Plus client.
run_oracle_live_sql() {
    local query="$1"
    local host="${DBMS_HOST:-${ORACLE_HOST:-localhost}}"
    local port="${DBMS_PORT:-${ORACLE_PORT:-1521}}"
    local service="${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}"
    local user="${DBMS_USER:-${ORACLE_USER:-system}}"
    local password="${DBMS_PASSWORD:-${ORACLE_PASSWORD:-}}"
    [[ "$host" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ &&
       "$port" =~ ^[0-9]{1,5}$ && "$service" =~ ^[A-Za-z0-9_.-]+$ &&
       "$user" =~ ^[A-Za-z][A-Za-z0-9_$#]*$ && -n "$password" &&
       "$password" != *'"'* && "$password" != *$'\n'* && "$password" != *$'\r'* ]] || return 1
    (( 10#$port >= 1 && 10#$port <= 65535 )) || return 1
    ! type command_ran >/dev/null 2>&1 || command_ran "sqlplus -L -s /nolog 표준입력: CONNECT $user@//$host:$port/$service; $("$query")"
    {
        printf '%s\n' 'WHENEVER OSERROR EXIT FAILURE' 'WHENEVER SQLERROR EXIT FAILURE' \
            'SET DEFINE OFF ECHO OFF VERIFY OFF'
        printf 'CONNECT %s/"%s"@//%s:%s/%s\n' "$user" "$password" "$host" "$port" "$service"
        "$query"
        printf '\nEXIT SUCCESS\n'
    } | (
        unset DBMS_PASSWORD ORACLE_PASSWORD
        exec sqlplus -L -s /nolog 2>/dev/null
    )
}


run_oracle_sql() {
    local query="$1" live field variable input records
    field="CATALOG_${ITEM_ID//-/}"
    variable="CIIP_ORACLE_$field"
    input="${!variable:-}"
    if [[ -z "${CIIP_ORACLE_NATIVE_DIRECTORY:-}" || "$input" != "$CIIP_ORACLE_NATIVE_DIRECTORY/native-$field" ]]; then
        if live=$(run_oracle_live_sql "$query"); then
            printf '%s\n' "$live"
            return 0
        fi
    else
        ! type command_ran >/dev/null 2>&1 || command_ran "일괄 실행기의 sqlplus -L -s /nolog 표준입력: CONNECT ${DBMS_USER:-${ORACLE_USER:-system}}@//${DBMS_HOST:-${ORACLE_HOST:-localhost}}:${DBMS_PORT:-${ORACLE_PORT:-1521}}/${DBMS_SID:-${ORACLE_SERVICE_NAME:-}}; $("$query")"
    fi
    [[ -n "$input" && -f "$input" && ! -L "$input" && -r "$input" ]] || return 1
    records=$(oracle_read_evidence "$field" "$input" rows) || return 1
    case "$query" in
        query_patch_version_inventory) printf '%s\n' "$records" | awk '/^CIIP:D25:VERSION:/' ;;
        query_patch_status_inventory) printf '%s\n' "$records" | awk '/^CIIP:D25:PATCH:/' ;;
        *) printf '%s\n' "$records" ;;
    esac
}
