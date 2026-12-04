-- Read only the format labels; never select verifier contents.
WITH formatted AS (
    SELECT TRIM(PASSWORD_VERSIONS) AS versions
    FROM DBA_USERS
    WHERE AUTHENTICATION_TYPE = 'PASSWORD'
      AND ACCOUNT_STATUS NOT LIKE '%LOCKED%'
      AND (ORACLE_MAINTAINED = 'N' OR USERNAME IN ('SYS', 'SYSTEM'))
)
SELECT 'CIIP:D08:' || COUNT(*) || ':' ||
       COUNT(CASE WHEN versions = '12C' THEN 1 END) || ':' ||
       COUNT(CASE WHEN REGEXP_LIKE(versions, '(^|[[:space:]])(10G|11G)([[:space:]]|$)') THEN 1 END) ||
       ':END'
FROM formatted;
