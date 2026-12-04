#!/bin/bash
# Run a framed read-only query against each connectable database.

scan_postgresql_catalogs() {
    local query="$1" pattern="$2" zero="$3" databases database state
    local checked=0 findings=0 incomplete=0
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    local list_query="SELECT 'CIIP:DB:' || CASE
        WHEN datname !~ '[[:cntrl:]]' THEN datname ELSE '' END
        FROM pg_catalog.pg_database WHERE datallowconn ORDER BY datname;"

    if databases="$(PGDATABASE=postgres PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" psql -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -c "$list_query" </dev/null 2>/dev/null)"; then
        while IFS= read -r database; do
            if [[ ! "$database" =~ ^CIIP:DB:([^[:cntrl:]]+)$ ]]; then
                incomplete=$((incomplete + 1))
                continue
            fi
            database="${BASH_REMATCH[1]}"
            # Treat catalog names as database names, never connection strings.
            if state="$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" psql -XAt -w -v ON_ERROR_STOP=1 \
                "${connection[@]}" -c "$query" </dev/null 2>/dev/null)" &&
                [[ "$state" =~ $pattern ]]; then
                checked=$((checked + 1))
                if [[ "$state" != "$zero" ]]; then findings=$((findings + 1)); fi
            else
                incomplete=$((incomplete + 1))
            fi
        done <<< "$databases"
    else
        incomplete=1
    fi
    printf '%s %s %s\n' "$checked" "$findings" "$incomplete"
}
