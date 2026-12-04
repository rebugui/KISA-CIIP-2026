#!/bin/bash
# Execute fixed read-only SQL without placing the password on the command line.

run_oracle_sql() {
    local time_limit="${1:-}"
    local -a client=(sqlplus -L -s /nolog)
    if [[ -n "$time_limit" ]]; then
        client=(timeout "$time_limit" "${client[@]}")
    fi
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
    {
        printf '%s\n' 'WHENEVER OSERROR EXIT FAILURE' 'WHENEVER SQLERROR EXIT FAILURE' \
            'SET DEFINE OFF ECHO OFF VERIFY OFF'
        printf 'CONNECT %s/"%s"@//%s:%s/%s\n' "$user" "$password" "$host" "$port" "$service"
        cat
        printf '\nEXIT SUCCESS\n'
    } | (
        unset DBMS_PASSWORD ORACLE_PASSWORD
        exec "${client[@]}" 2>/dev/null
    )
}

query_oracle_catalog() {
    local query_file="$1"
    [[ -r "$query_file" ]] || return 1
    {
        printf '%s\n' 'SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767'
        cat -- "$query_file"
    } | run_oracle_sql
}
