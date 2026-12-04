-- Resolve DEFAULT before applying the guide thresholds and Oracle reuse semantics.
WITH configured_limits AS (
    SELECT PROFILE,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_TIME' THEN LIMIT END) AS reuse_time,
           MAX(CASE WHEN RESOURCE_NAME = 'PASSWORD_REUSE_MAX' THEN LIMIT END) AS reuse_max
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
      AND u.ACCOUNT_STATUS NOT LIKE '%LOCKED%'
), normalized AS (
    SELECT reuse_time, reuse_max,
           CASE WHEN REGEXP_LIKE(reuse_time, '^([0-9]+([.,][0-9]+)?|[.,][0-9]+)$')
                THEN NVL(TO_NUMBER(REGEXP_SUBSTR(reuse_time, '^[0-9]+')), 0) END AS days,
           CASE WHEN REGEXP_LIKE(reuse_max, '^[0-9]+$')
                THEN TO_NUMBER(reuse_max) END AS changes
    FROM account_limits
), classified AS (
    SELECT CASE
        WHEN reuse_time = 'UNLIMITED' AND reuse_max = 'UNLIMITED' THEN 'UNRESTRICTED'
        -- An unlimited resource alongside a positive finite resource prohibits reuse.
        WHEN (reuse_time = 'UNLIMITED' AND changes > 0) OR
             (reuse_max = 'UNLIMITED' AND
              REGEXP_LIKE(reuse_time, '^[0-9]*([.,][0-9]+)?$') AND
              REGEXP_LIKE(reuse_time, '[1-9]')) THEN 'RESTRICTED'
        WHEN days >= 365 AND changes >= 10 THEN 'RESTRICTED'
        WHEN days IS NOT NULL AND changes IS NOT NULL THEN 'UNRESTRICTED'
        WHEN days = 0 AND reuse_max = 'UNLIMITED' THEN 'UNRESTRICTED'
        WHEN changes = 0 AND reuse_time = 'UNLIMITED' THEN 'UNRESTRICTED'
        ELSE 'UNKNOWN'
    END AS policy
    FROM normalized
)
SELECT 'CIIP:D05:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'RESTRICTED' THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN policy = 'UNRESTRICTED' THEN 1 END))) ||
       ':END' AS CIIP_EVIDENCE
FROM classified;
