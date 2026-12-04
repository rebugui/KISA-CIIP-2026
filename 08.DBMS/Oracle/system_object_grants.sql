WITH dba_grantees AS (
    SELECT grantee
    FROM dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
)
SELECT 'CIIP:D11:' || COUNT(*) || ':END'
FROM dba_tab_privs
WHERE (owner = 'SYS' OR table_name LIKE 'DBA!_%' ESCAPE '!')
  AND privilege <> 'EXECUTE'
  AND grantee NOT IN (
      'PUBLIC', 'AQ_ADMINISTRATOR_ROLE', 'AQ_USER_ROLE', 'AURORA$JIS$UTILITY$',
      'OSE$HTTP$ADMIN', 'TRACESVR', 'CTXSYS', 'DBA', 'DELETE_CATALOG_ROLE',
      'EXECUTE_CATALOG_ROLE', 'EXP_FULL_DATABASE', 'GATHER_SYSTEM_STATISTICS',
      'HS_ADMIN_ROLE', 'IMP_FULL_DATABASE', 'LOGSTDBY_ADMINISTRATOR', 'MDSYS',
      'ODM', 'OEM_MONITOR', 'OLAPSYS', 'ORDSYS', 'OUTLN', 'RECOVERY_CATALOG_OWNER',
      'SELECT_CATALOG_ROLE', 'SNMPAGENT', 'SYSTEM', 'WKSYS', 'WKUSER', 'WMSYS',
      'WM_ADMIN_ROLE', 'XDB', 'LBACSYS', 'PERFSTAT', 'XDBADMIN'
  )
  AND NOT EXISTS (
      SELECT 1 FROM dba_grantees WHERE dba_grantees.grantee = dba_tab_privs.grantee
  )
  AND NOT EXISTS (
      SELECT 1 FROM dba_users
      WHERE username = dba_tab_privs.grantee AND oracle_maintained = 'Y'
  )
  AND NOT EXISTS (
      SELECT 1 FROM dba_roles
      WHERE role = dba_tab_privs.grantee AND oracle_maintained = 'Y'
  );
