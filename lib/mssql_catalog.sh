#!/bin/bash
# Execute a fixed read-only SQL Server query with the configured authentication mode.

query_mssql_catalog() {
    local query="$1" database="${2:-master}"
    local host="${DB_HOST:-localhost}" port="${DB_PORT:-1433}"
    local password="${DB_PASSWORD:-${SQLCMDPASSWORD:-}}"
    local -a client=(sqlcmd -S "tcp:$host,$port" -d "$database" -b -l 5 -t 15 -h -1 -W)
    if [[ -n "${DB_USER:-}" ]]; then
        client+=(-U "$DB_USER")
    else
        client+=(-E)
    fi
    if [[ "${CIIP_MSSQL_TRUST_SERVER_CERT:-0}" == 1 ]]; then
        client+=(-C)
    fi
    SQLCMDPASSWORD="$password" "${client[@]}" -Q "SET NOCOUNT ON; $query" </dev/null 2>/dev/null
}

query_mssql_login_inventory() {
    query_mssql_catalog "IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH accounts AS (
            SELECT name FROM sys.server_principals
            WHERE type IN ('S','U','G','E','X') AND is_disabled = 0
              AND name NOT IN ('##MS_PolicyEventProcessingLogin##','##MS_PolicyTsqlExecutionLogin##')
        )
        SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END') FROM accounts
        UNION ALL
        SELECT CONCAT('CIIP:D02:ACCOUNT:', name, ':END') FROM accounts
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;"
}
