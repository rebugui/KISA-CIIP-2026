-- Use a session with full metadata visibility. Export only the final count row.
-- Altibase 7.3 does not support granting roles to PUBLIC.
SELECT 'CIIP:D18:COUNT:0:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM (
    SELECT GRANTEE_ID FROM SYSTEM_.SYS_GRANT_OBJECT_ WHERE GRANTEE_ID = 0
    UNION ALL
    SELECT GRANTEE_ID FROM SYSTEM_.SYS_GRANT_SYSTEM_ WHERE GRANTEE_ID = 0
) public_grants;
