-- Run with visibility of DBA_USERS in the target Oracle service.
WITH accounts AS (
    SELECT USERNAME FROM DBA_USERS
    WHERE (ORACLE_MAINTAINED = 'N' OR USERNAME IN ('SYS', 'SYSTEM'))
      AND AUTHENTICATION_TYPE <> 'NONE'
)
SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM accounts
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USERNAME || ':END' FROM accounts;
