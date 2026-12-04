-- MySQL 8.x. Run with complete grant and role catalog visibility.
WITH RECURSIVE admin_accounts (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Super_priv = 'Y' OR Grant_priv = 'Y' OR Create_user_priv = 'Y'
       OR Create_role_priv = 'Y' OR Drop_role_priv = 'Y'
       OR Reload_priv = 'Y' OR Shutdown_priv = 'Y' OR File_priv = 'Y'
       OR Process_priv = 'Y' OR Create_tablespace_priv = 'Y'
       OR Repl_client_priv = 'Y' OR Repl_slave_priv = 'Y' OR Show_db_priv = 'Y'
    UNION DISTINCT
    SELECT User, Host FROM mysql.global_grants
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST
    FROM mysql.role_edges e JOIN admin_accounts a
      ON BINARY e.FROM_USER = BINARY a.User AND e.FROM_HOST = a.Host
), target AS (
    SELECT CONCAT(User, '@', Host, '|SYSTEM:ADMIN') AS entry FROM admin_accounts
    WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
      AND LENGTH(TRIM(@@GLOBAL.mandatory_roles)) = 0
)
SELECT CONCAT('CIIP:D04:COUNT:', COUNT(*), ':END') FROM target
UNION ALL
SELECT CONCAT('CIIP:D04:GRANT:', entry, ':END') FROM target;
