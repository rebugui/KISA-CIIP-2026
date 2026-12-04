WITH settings AS (
    SELECT i.inst_id, i.version, p.name, UPPER(p.value) AS value
    FROM gv$instance i
    LEFT JOIN gv$system_parameter p ON p.inst_id = i.inst_id
        AND p.name IN ('os_roles', 'remote_os_roles', 'remote_os_authent')
), instance_status AS (
    SELECT inst_id,
           CASE
               WHEN COUNT(CASE WHEN value = 'TRUE' THEN 1 END) > 0 THEN 'ENABLED'
               WHEN COUNT(DISTINCT CASE WHEN name IN ('os_roles', 'remote_os_roles')
                                        AND value = 'FALSE' THEN name END) = 2
                AND (COUNT(CASE WHEN name = 'remote_os_authent' AND value = 'FALSE' THEN 1 END) = 1
                     OR (COUNT(CASE WHEN name = 'remote_os_authent' THEN 1 END) = 0
                         AND TO_NUMBER(REGEXP_SUBSTR(MAX(version), '^[0-9]+')) >= 21))
                   THEN 'DISABLED'
               ELSE 'UNKNOWN'
           END AS status
    FROM settings
    GROUP BY inst_id
)
SELECT 'CIIP:D19:' ||
       CASE
           WHEN COUNT(CASE WHEN status = 'ENABLED' THEN 1 END) > 0 THEN 'ENABLED'
           WHEN COUNT(*) > 0 AND COUNT(CASE WHEN status = 'DISABLED' THEN 1 END) = COUNT(*)
               THEN 'DISABLED'
           ELSE 'UNKNOWN'
       END || ':END'
FROM instance_status;
