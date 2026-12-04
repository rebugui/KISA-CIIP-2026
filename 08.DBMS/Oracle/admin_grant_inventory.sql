WITH grants AS (
    SELECT username || '|SYSTEM:SYSDBA' AS entry
    FROM v$pwfile_users
    WHERE sysdba = 'TRUE' AND username <> 'INTERNAL'
    UNION
    SELECT grantee || '|SYSTEM:' || privilege
    FROM dba_sys_privs
    WHERE admin_option = 'YES'
    UNION
    SELECT grantee || '|ROLE:DBA'
    FROM dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
)
SELECT 'CIIP:D04:COUNT:' || COUNT(*) || ':END' FROM grants
UNION ALL
SELECT 'CIIP:D04:GRANT:' || entry || ':END' FROM grants;
