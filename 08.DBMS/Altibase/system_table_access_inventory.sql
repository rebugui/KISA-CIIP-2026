-- Catalog evidence for the D-11 effective-access review.
-- Review the protected table scope and expand role memberships and system privileges.
-- Verify effective access with a non-DBA test account before preparing framed
-- D-11 evidence. On Altibase 7.2 Open Edition, a fresh account can query some
-- SYSTEM_ catalog tables even though an explicit SELECT grant is rejected.
SELECT u.USER_NAME AS owner_name, t.TABLE_NAME,
       CASE WHEN g.GRANTEE_ID = 0 THEN 'PUBLIC' ELSE grantee.USER_NAME END AS grantee_name,
       p.PRIV_NAME
FROM SYSTEM_.SYS_TABLES_ t
JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = t.USER_ID
LEFT JOIN SYSTEM_.SYS_GRANT_OBJECT_ g
       ON g.USER_ID = t.USER_ID AND g.OBJ_ID = t.TABLE_ID AND g.OBJ_TYPE = 'T'
LEFT JOIN SYSTEM_.SYS_USERS_ grantee ON grantee.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID
WHERE u.USER_NAME = 'SYSTEM_';

SELECT g.GRANTEE_ID, g.ROLE_ID, u.USER_NAME AS grantee_name, r.USER_NAME AS role_name
FROM SYSTEM_.SYS_USER_ROLES_ g
LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_USERS_ r ON r.USER_ID = g.ROLE_ID;

SELECT g.GRANTEE_ID, u.USER_NAME AS grantee_name, p.PRIV_NAME
FROM SYSTEM_.SYS_GRANT_SYSTEM_ g
LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = g.GRANTEE_ID
LEFT JOIN SYSTEM_.SYS_PRIVILEGES_ p ON p.PRIV_ID = g.PRIV_ID;
