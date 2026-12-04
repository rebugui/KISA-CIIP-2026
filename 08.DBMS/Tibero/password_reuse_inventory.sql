-- Tibero 6/7. Resolve DEFAULT for both reuse resources before evaluation.
WITH configured_limits AS (
    SELECT PROFILE,
           CASE WHEN COUNT(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN 1 END) = 1
                THEN MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN "LIMIT" END)
           END AS reuse_time,
           CASE WHEN COUNT(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN 1 END) = 1
                THEN MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN "LIMIT" END)
           END AS reuse_max
    FROM DBA_PROFILES
    WHERE RESOURCE_TYPE = 'PASSWORD'
      AND RESOURCE_NAME IN ('PASSWORD_REUSE_TIME', 'PASSWORD_REUSE_MAX')
    GROUP BY PROFILE
), account_limits AS (
    SELECT CASE WHEN p.reuse_time = 'DEFAULT' THEN d.reuse_time ELSE p.reuse_time END AS reuse_time,
           CASE WHEN p.reuse_max = 'DEFAULT' THEN d.reuse_max ELSE p.reuse_max END AS reuse_max
    FROM DBA_USERS u
    LEFT JOIN configured_limits p ON p.PROFILE = u.PROFILE
    LEFT JOIN configured_limits d ON d.PROFILE = 'DEFAULT'
    WHERE u.AUTHENTICATION_TYPE = 'PASSWORD'
), classified AS (
    SELECT CASE
        WHEN reuse_time = 'UNLIMITED' AND reuse_max = 'UNLIMITED' THEN 'UNKNOWN'
        WHEN (reuse_time = 'UNLIMITED' OR
              REGEXP_LIKE(reuse_time, '^([1-9][0-9]*([.][0-9]+)?|0?[.]0*[1-9][0-9]*)$'))
         AND (reuse_max = 'UNLIMITED' OR REGEXP_LIKE(reuse_max, '^[1-9][0-9]*$')) THEN 'RESTRICTED'
        ELSE 'UNKNOWN'
    END AS policy
    FROM account_limits
)
SELECT 'CIIP:D05:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END))) ||
       ':0:END' AS CIIP_EVIDENCE
FROM classified;
