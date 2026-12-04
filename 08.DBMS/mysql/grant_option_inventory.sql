-- MySQL 8.x. Run with full grant catalog visibility.
WITH grantees AS (
    SELECT User, Host FROM mysql.user WHERE Grant_priv = 'Y'
    UNION SELECT User, Host FROM mysql.db WHERE Grant_priv = 'Y'
    UNION SELECT User, Host FROM mysql.tables_priv WHERE FIND_IN_SET('Grant', Table_priv)
    UNION SELECT User, Host FROM mysql.procs_priv WHERE FIND_IN_SET('Grant', Proc_priv)
    UNION SELECT User, Host FROM mysql.global_grants WHERE WITH_GRANT_OPTION = 'Y'
    UNION SELECT User, Host FROM mysql.proxies_priv WHERE With_grant = 1
), accounts AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account
    FROM grantees g JOIN mysql.user u USING (User, Host)
    WHERE u.account_locked = 'N'
)
SELECT CONCAT('CIIP:D21:COUNT:', COUNT(*), ':END') FROM accounts
UNION ALL
SELECT CONCAT('CIIP:D21:ACCOUNT:', account, ':END') FROM accounts;
