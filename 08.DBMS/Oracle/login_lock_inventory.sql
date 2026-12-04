-- Resolve per-account DEFAULT resources against the DEFAULT profile.
WITH profiles AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'FAILED_LOGIN_ATTEMPTS' THEN LIMIT END) AS attempts,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_LOCK_TIME' THEN LIMIT END) AS lock_time
    FROM DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('FAILED_LOGIN_ATTEMPTS', 'PASSWORD_LOCK_TIME')
    GROUP BY PROFILE
), settings AS (
    SELECT CASE WHEN p.attempts = 'DEFAULT' THEN d.attempts ELSE p.attempts END AS attempts,
           CASE WHEN p.lock_time = 'DEFAULT' THEN d.lock_time ELSE p.lock_time END AS lock_time
    FROM DBA_USERS u
    LEFT JOIN profiles p ON p.PROFILE = u.PROFILE
    LEFT JOIN profiles d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
      AND u.ACCOUNT_STATUS NOT LIKE '%LOCKED%'
      AND (u.ORACLE_MAINTAINED = 'N' OR u.USERNAME IN ('SYS', 'SYSTEM'))
), computed AS (
    SELECT CASE
        WHEN attempts = 'UNLIMITED' OR REGEXP_LIKE(TRIM(attempts), '^0+$') THEN 'DISABLED'
        WHEN REGEXP_LIKE(TRIM(lock_time), '^0+([.,]0+)?$') THEN 'DISABLED'
        WHEN REGEXP_LIKE(TRIM(attempts), '^[1-9][0-9]*$')
          AND (lock_time = 'UNLIMITED' OR
               REGEXP_LIKE(TRIM(lock_time), '^([1-9][0-9]*([.,][0-9]+)?|0?[.,][0-9]*[1-9][0-9]*)$'))
          THEN 'ENABLED'
        ELSE 'UNKNOWN'
    END AS state
    FROM settings
)
SELECT 'CIIP:D09:' || COUNT(*) || ':' ||
       COUNT(CASE WHEN state = 'ENABLED' THEN 1 END) || ':' ||
       COUNT(CASE WHEN state = 'DISABLED' THEN 1 END) || ':END'
FROM computed;
