-- Tibero. Resolve inherited DEFAULT limits for database password accounts.
WITH configured_limits AS (
    SELECT PROFILE, CASE WHEN COUNT(*) = 1 THEN MAX("LIMIT") END AS attempts
    FROM DBA_PROFILES
    WHERE RESOURCE_NAME = 'FAILED_LOGIN_ATTEMPTS' AND RESOURCE_TYPE = 'PASSWORD'
    GROUP BY PROFILE
), account_limits AS (
    SELECT CASE WHEN p.attempts = 'DEFAULT' THEN d.attempts ELSE p.attempts END AS attempts
    FROM DBA_USERS u
    LEFT JOIN configured_limits p ON p.PROFILE = u.PROFILE
    LEFT JOIN configured_limits d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
)
SELECT 'CIIP:D09:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN REGEXP_LIKE(attempts, '^[1-9][0-9]*$') THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN attempts = 'UNLIMITED' THEN 1 END))) || ':END'
       AS CIIP_EVIDENCE
FROM account_limits;
