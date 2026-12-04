-- SYSTEM_ owns the system catalog and cannot open a normal database session.
-- Altibase 7.3. Use full catalog visibility. Output policy settings only.
WITH settings AS (
    SELECT USER_NAME,
           CASE WHEN PASSWORD_LIMIT_FLAG = 'T' AND PASSWORD_LIFE_TIME > 0
                    THEN TRIM(TO_CHAR(PASSWORD_LIFE_TIME))
                WHEN PASSWORD_LIMIT_FLAG = 'T' AND PASSWORD_LIFE_TIME = 0
                    THEN 'UNLIMITED'
                ELSE 'UNKNOWN' END AS lifetime,
           CASE WHEN PASSWORD_LIMIT_FLAG = 'T'
                    THEN COALESCE(PASSWORD_VERIFY_FUNCTION, 'NONE')
                ELSE 'UNKNOWN' END AS verify_function
    FROM SYSTEM_.DBA_USERS_
    WHERE USER_TYPE = 'U' AND USER_NAME <> 'SYSTEM_'
)
SELECT 'CIIP:D03:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM settings
UNION ALL
SELECT 'CIIP:D03:ACCOUNT:' || USER_NAME || ':' || lifetime || ':' || verify_function || ':END'
FROM settings;
