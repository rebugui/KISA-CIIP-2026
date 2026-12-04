-- MySQL 8.x. Run with complete grant catalog visibility.
WITH RECURSIVE acl (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
       OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y'
    UNION DISTINCT
    SELECT User, Host FROM mysql.db
    WHERE (Db = 'mysql' OR (@@GLOBAL.partial_revokes = 0 AND 'mysql' LIKE Db))
      AND (Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
           OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y')
    UNION DISTINCT
    SELECT User, Host FROM mysql.tables_priv
    WHERE Db = 'mysql' AND (Table_priv <> '' OR Column_priv <> '')
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST FROM mysql.role_edges e JOIN acl
      ON BINARY e.FROM_USER = BINARY acl.User AND e.FROM_HOST = acl.Host
), accounts AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account
    FROM acl JOIN mysql.user u ON BINARY acl.User = BINARY u.User AND acl.Host = u.Host
    WHERE u.account_locked = 'N'
      AND u.User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
      AND LENGTH(TRIM(@@GLOBAL.mandatory_roles)) = 0
      -- Restrictions on other schemas do not change access to mysql.
      AND NOT EXISTS (
          SELECT 1
          FROM mysql.user AS principal
          CROSS JOIN JSON_TABLE(
              COALESCE(principal.User_attributes, JSON_OBJECT()),
              '$.Restrictions[*]' COLUMNS (schema_name VARCHAR(64) PATH '$.Database')
          ) AS restriction
          WHERE LOWER(restriction.schema_name) = 'mysql'
      )
)
SELECT CONCAT('CIIP:D11:COUNT:', COUNT(*), ':END') FROM accounts
UNION ALL
SELECT CONCAT('CIIP:D11:ACCOUNT:', account, ':END') FROM accounts;
