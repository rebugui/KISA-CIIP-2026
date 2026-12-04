WITH public_roles AS (
    SELECT DISTINCT granted_role AS role_name
    FROM dba_role_privs
    START WITH grantee = 'PUBLIC'
    CONNECT BY NOCYCLE PRIOR granted_role = grantee
), application_grants AS (
    SELECT owner, grantee FROM dba_tab_privs
    UNION
    SELECT owner, grantee FROM dba_col_privs
), classified AS (
    SELECT p.role_name,
           CASE
               WHEN p.role_name IN ('DBA', 'SELECT_CATALOG_ROLE', 'EXECUTE_CATALOG_ROLE', 'DELETE_CATALOG_ROLE')
                 OR EXISTS (
                     SELECT 1 FROM application_grants a
                     JOIN dba_users u ON u.username = a.owner AND u.oracle_maintained = 'N'
                     WHERE a.grantee = p.role_name
                 ) THEN 'PROTECTED'
               WHEN NVL(r.oracle_maintained, 'N') <> 'Y' THEN 'REVIEW'
           END AS scope
    FROM public_roles p
    LEFT JOIN dba_roles r ON r.role = p.role_name
)
SELECT 'CIIP:D18:COUNT:' ||
       COUNT(CASE WHEN scope = 'PROTECTED' THEN 1 END) || ':' || COUNT(scope) || ':END'
FROM classified;
