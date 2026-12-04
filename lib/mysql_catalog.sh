#!/bin/bash
# Read-only MySQL catalog client. An explicit DB_PORT selects TCP.

run_mysql_catalog() {
    local user="$1" password="$2"
    shift 2
    local -a options=(--batch --skip-column-names --connect-timeout=5
        -h "${DB_HOST:-localhost}" -P "${DB_PORT:-3306}" -u "$user")

    if [[ -n "${DB_PORT:-}" ]]; then
        options+=(--protocol=TCP)
    fi
    if [[ -n "$password" ]]; then
        local -x MYSQL_PWD="$password"
    fi
    mysql "${options[@]}" "$@"
}
