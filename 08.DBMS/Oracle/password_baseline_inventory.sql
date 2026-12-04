-- Resolve the effective resources for unlocked password accounts in the target container.
WITH profile_settings AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_LIFE_TIME' THEN LIMIT END) AS lifetime,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_VERIFY_FUNCTION' THEN LIMIT END) AS verify_function
    FROM DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_LIFE_TIME', 'PASSWORD_VERIFY_FUNCTION')
    GROUP BY PROFILE
), settings AS (
    SELECT u.USERNAME,
           COALESCE(CASE WHEN p.lifetime = 'DEFAULT' THEN d.lifetime ELSE p.lifetime END,
                    'UNKNOWN') AS lifetime,
           COALESCE(CASE WHEN p.verify_function = 'DEFAULT' THEN d.verify_function ELSE p.verify_function END,
                    'UNKNOWN') AS verify_function
    FROM DBA_USERS u
    LEFT JOIN profile_settings p ON p.PROFILE = u.PROFILE
    LEFT JOIN profile_settings d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
      AND u.ACCOUNT_STATUS NOT LIKE '%LOCKED%'
)
SELECT 'CIIP:D03:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM settings
UNION ALL
SELECT 'CIIP:D03:ACCOUNT:' || USERNAME || ':' || REPLACE(lifetime, ',', '.') || ':' || verify_function || ':END'
FROM settings;
