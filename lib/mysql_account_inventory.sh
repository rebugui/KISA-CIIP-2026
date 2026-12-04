#!/bin/bash

source "${LIB_DIR}/mysql_catalog.sh"

diagnose_mysql_account_inventory() (
    local query_file="$1" policy="$2" anchor="$3"
    with_mysql_account_inventory "$query_file" "$policy" diagnose_dbms_account_inventory "$anchor"
)

with_mysql_account_inventory() (
    local query_file="$1" evidence="$2" diagnosis="$3" snapshot
    shift 3
    if [[ -f "$evidence" && -r "$evidence" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" < "$query_file" > "$snapshot" 2>/dev/null; then
            "$diagnosis" "$snapshot" "$evidence" "$@"
            return
        fi
    fi
    "$diagnosis" "" "$evidence" "$@"
)
