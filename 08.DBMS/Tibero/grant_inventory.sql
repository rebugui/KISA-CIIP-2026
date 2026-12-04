-- Tibero administrative grants. Use a read-only session with full catalog visibility.
WITH administrative_privileges AS (
    SELECT GRANTEE, PRIVILEGE, ADMIN_OPTION
    FROM DBA_SYS_PRIVS
    WHERE PRIVILEGE IS NULL OR PRIVILEGE NOT IN (
        'CREATE SESSION', 'ALTER SESSION', 'CREATE TABLE', 'CREATE VIEW',
        'CREATE SEQUENCE', 'CREATE SYNONYM', 'CREATE PROCEDURE', 'CREATE TRIGGER',
        'CREATE TYPE', 'CREATE CLUSTER', 'CREATE INDEXTYPE', 'CREATE OPERATOR',
        'CREATE LIBRARY', 'CREATE MATERIALIZED VIEW', 'CREATE DATABASE LINK'
    )
), administrative_role_grants AS (
    -- Walk from a privileged role out to the accounts and roles that inherit it.
    SELECT GRANTEE, GRANTED_ROLE, ADMIN_OPTION
    FROM DBA_ROLE_PRIVS
    START WITH GRANTED_ROLE = 'DBA'
            OR GRANTED_ROLE IN (SELECT GRANTEE FROM administrative_privileges)
    CONNECT BY NOCYCLE PRIOR GRANTEE = GRANTED_ROLE
), grants AS (
    SELECT GRANTEE || '|SYSTEM:' || PRIVILEGE ||
           CASE WHEN ADMIN_OPTION = 'YES' THEN ':ADMIN' ELSE '' END AS entry
    FROM administrative_privileges
    UNION
    SELECT GRANTEE || '|ROLE:' || GRANTED_ROLE ||
           CASE WHEN ADMIN_OPTION = 'YES' THEN ':ADMIN' ELSE '' END
    FROM administrative_role_grants
    UNION
    SELECT 'SYS|BUILTIN' FROM DBA_USERS WHERE USERNAME = 'SYS'
)
SELECT 'CIIP:D04ADMIN:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM grants
UNION ALL
SELECT 'CIIP:D04ADMIN:GRANT:' || entry || ':END' FROM grants;
