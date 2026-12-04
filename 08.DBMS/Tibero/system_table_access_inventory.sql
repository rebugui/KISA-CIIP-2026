-- Catalog evidence for the D-11 effective-access review.
-- Identify protected tables and views and expand role memberships and system privileges.
SELECT o.OWNER, o.OBJECT_NAME, o.OBJECT_TYPE, p.GRANTEE, p.PRIVILEGE
FROM DBA_OBJECTS o
LEFT JOIN DBA_TAB_PRIVS p ON p.OWNER = o.OWNER AND p.TABLE_NAME = o.OBJECT_NAME
                          AND p.PRIVILEGE <> 'EXECUTE'
WHERE o.OBJECT_TYPE IN ('TABLE', 'VIEW')
  AND (o.OWNER = 'SYS' OR o.OBJECT_NAME LIKE 'DBA!_%' ESCAPE '!');

SELECT GRANTEE, GRANTED_ROLE FROM DBA_ROLE_PRIVS;
SELECT GRANTEE, PRIVILEGE FROM DBA_SYS_PRIVS;
