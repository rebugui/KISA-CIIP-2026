-- Altibase administrative grants. Use a read-only session with full catalog visibility.
-- Roles cannot contain roles. Keep roles with administrative system privileges,
-- and exclude own-schema and session privileges from this check.
WITH administrative_privileges AS (
    SELECT g.GRANTEE_ID, p.PRIV_NAME
    FROM SYSTEM_.SYS_GRANT_SYSTEM_ g
    LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
    WHERE p.PRIV_NAME IS NULL OR p.PRIV_NAME NOT IN (
        'ALTER_SESSION', 'CREATE_SESSION', 'CREATE_DATABASE_LINK', 'CREATE_LIBRARY',
        'CREATE_MATERIALIZED_VIEW', 'CREATE_PROCEDURE', 'CREATE_SEQUENCE',
        'CREATE_SYNONYM', 'CREATE_TABLE', 'CREATE_TRIGGER', 'CREATE_VIEW'
    )
), grants AS (
    SELECT u.USER_NAME || '|SYSTEM:' || p.PRIV_NAME AS entry
    FROM administrative_privileges p
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = p.GRANTEE_ID
    UNION
    SELECT u.USER_NAME || '|ROLE:' || r.USER_NAME
    FROM SYSTEM_.SYS_USER_ROLES_ g
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
    LEFT JOIN SYSTEM_.SYS_USERS_ r ON r.USER_ID = g.ROLE_ID
    WHERE r.USER_ID IS NULL OR EXISTS (
        SELECT 1 FROM administrative_privileges p WHERE p.GRANTEE_ID = g.ROLE_ID
    )
    UNION
    SELECT USER_NAME || '|BUILTIN' FROM SYSTEM_.SYS_USERS_ WHERE USER_NAME IN ('SYS', 'SYSTEM_')
)
SELECT 'CIIP:D04ADMIN:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM grants
UNION ALL
SELECT 'CIIP:D04ADMIN:GRANT:' || entry || ':END' FROM grants;
