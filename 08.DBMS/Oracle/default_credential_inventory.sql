WITH defaults AS (
    SELECT u.account_status
    FROM dba_users_with_defpwd d
    LEFT JOIN dba_users u ON u.username = d.username
), status_counts AS (
    SELECT COUNT(CASE WHEN account_status IS NOT NULL
                           AND NOT REGEXP_LIKE(account_status, '(^| & )LOCKED( & |$)')
                      THEN 1 END) AS unlocked,
           COUNT(*) - COUNT(account_status) AS unknown
    FROM defaults
)
SELECT 'CIIP:D01:' ||
       CASE
           WHEN unlocked > 0 THEN 'DEFAULT'
           WHEN unknown = 0
                AND EXISTS (SELECT 1 FROM dba_users WHERE username = 'SYSTEM') THEN 'SAFE'
           ELSE 'UNKNOWN'
       END || ':END'
FROM status_counts;
