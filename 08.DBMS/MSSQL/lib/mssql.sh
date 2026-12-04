#!/bin/bash
DBMS_PRODUCT=MSSQL
source "$SCRIPT_DIR/lib/catalog_review.sh" || return 1

catalog_endpoint() {
    printf '%s:%s' "${DB_HOST:-localhost}" "${DB_PORT:-1433}"
}

dbms_fields() {
    case "$1" in
        D-02) echo APPROVED_LOGINS ;;
        D-04) echo APPROVED_ADMIN_GRANTS ;;
        D-06) echo ACCOUNT_USAGE_EVIDENCE ;;
        D-25) echo APPROVED_BUILD ;;
    esac
}

catalog_field_guide() {
    case "$1" in
        APPROVED_LOGINS) echo '승인된 SQL Server 로그인 이름을 한 줄에 하나씩 입력' ;;
        APPROVED_ADMIN_GRANTS) echo '기관이 승인한 로그인과 권한을 카탈로그 행 형식으로 한 줄씩 입력' ;;
        ACCOUNT_USAGE_EVIDENCE) echo '로그인과 사용 구분(INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN)을 탭으로 구분' ;;
        APPROVED_BUILD) echo '공급사 권고와 대조한 기관 승인 빌드 번호를 한 줄로 입력' ;;
    esac
}
dbms_target || return 1

# A batch can override the selected database for each of these four items.
# Encode its name so history comparisons preserve whitespace, quotes and UTF-8.
case "${BASH_SOURCE[1]##*/}" in
    D18_check.sh|D20_check.sh|D21_check.sh|D26_check.sh)
        CIIP_REPORT_INSTANCE="db-$(printf '%s' "${1:-${CIIP_MSSQL_DATABASE:-master}}" | od -An -v -tx1 | tr -d '[:space:]')"
        ;;
    *) CIIP_REPORT_INSTANCE=server ;;
esac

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
