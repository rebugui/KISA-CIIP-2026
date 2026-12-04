WITH object_grants AS (
    SELECT owner, grantee FROM dba_tab_privs WHERE grantable = 'YES'
    UNION
    SELECT owner, grantee FROM dba_col_privs WHERE grantable = 'YES'
), direct_grantees AS (
    SELECT DISTINCT p.grantee
    FROM object_grants p
    WHERE p.owner NOT IN ('SYS', 'MDSYS', 'ORDPLUGINS', 'ORDSYS', 'SYSTEM', 'WMSYS', 'SDB', 'LBACSYS')
      AND NOT EXISTS (
          SELECT 1 FROM dba_users u
          WHERE u.username = p.owner AND u.oracle_maintained = 'Y'
      )
      AND (p.grantee = 'PUBLIC' OR (
          NOT EXISTS (SELECT 1 FROM dba_roles r WHERE r.role = p.grantee)
          AND NOT EXISTS (
              SELECT 1 FROM dba_role_privs r
              WHERE r.grantee = p.grantee AND r.granted_role = 'DBA'
          )
      ))
)
SELECT 'CIIP:D21:COUNT:' || COUNT(*) || ':END' FROM direct_grantees
UNION ALL
SELECT 'CIIP:D21:ACCOUNT:' || grantee || ':END' FROM direct_grantees;
