WITH login_accounts AS (
    SELECT username
    FROM dba_users
    WHERE INSTR(account_status, 'LOCKED') = 0
      AND NVL(authentication_type, 'NONE') <> 'NONE'
)
SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM login_accounts
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || username || ':END' FROM login_accounts;
