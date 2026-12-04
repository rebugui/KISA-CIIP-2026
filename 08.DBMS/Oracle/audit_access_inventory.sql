WITH audit_objects AS (
    SELECT DISTINCT owner, object_name
    FROM dba_objects
    WHERE (owner IN ('SYS', 'SYSTEM') AND object_name IN ('AUD$', 'FGA_LOG$', 'UNIFIED_AUDIT_TRAIL', 'DBA_AUDIT_TRAIL', 'DBA_FGA_AUDIT_TRAIL'))
       OR (owner = 'AUDSYS' AND object_name = 'AUD$UNIFIED')
), audit_grants AS (
    SELECT p.grantee
    FROM dba_tab_privs p
    JOIN audit_objects a ON a.owner = p.owner AND a.object_name = p.table_name
    UNION
    SELECT p.grantee
    FROM dba_col_privs p
    JOIN audit_objects a ON a.owner = p.owner AND a.object_name = p.table_name
    UNION
    SELECT 'AUDIT_VIEWER' FROM dual
    UNION
    SELECT 'AUDIT_ADMIN' FROM dual
), role_recipients AS (
    SELECT grantee
    FROM dba_role_privs
    START WITH granted_role IN (SELECT grantee FROM audit_grants)
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
), principals AS (
    SELECT owner AS principal FROM audit_objects
    UNION
    SELECT grantee FROM audit_grants WHERE grantee NOT IN ('AUDIT_VIEWER', 'AUDIT_ADMIN')
    UNION
    SELECT grantee FROM role_recipients
), review_scope AS (
    SELECT principal
    FROM principals p
    WHERE p.principal IN ('SYS', 'SYSTEM', 'AUDSYS', 'PUBLIC')
       OR (NOT EXISTS (SELECT 1 FROM dba_users u WHERE u.username = p.principal AND u.oracle_maintained = 'Y')
           AND NOT EXISTS (SELECT 1 FROM dba_roles r WHERE r.role = p.principal AND r.oracle_maintained = 'Y'))
)
SELECT 'CIIP:D17:COUNT:' || COUNT(*) || ':END' FROM review_scope
UNION ALL
SELECT 'CIIP:D17:ACCOUNT:' || principal || ':END' FROM review_scope;
