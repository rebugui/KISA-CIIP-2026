-- Capture the complete result in the authorized database session.
-- Keep the built-in PUBLIC principal for existing account and usage evidence.
WITH accounts AS (
    SELECT USER_NAME
    FROM SYSTEM_.SYS_USERS_
    WHERE COALESCE(USER_TYPE, 'U') <> 'R' OR USER_NAME = 'PUBLIC'
)
SELECT 'CIIP:D02:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM accounts
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USER_NAME || ':END'
FROM accounts;
