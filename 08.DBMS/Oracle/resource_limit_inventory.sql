SELECT 'CIIP:D22:' ||
       CASE
           WHEN COUNT(CASE WHEN UPPER(value) = 'FALSE' THEN 1 END) > 0 THEN 'FALSE'
           WHEN COUNT(*) > 0 AND COUNT(CASE WHEN UPPER(value) = 'TRUE' THEN 1 END) = COUNT(*)
                THEN 'TRUE'
           ELSE 'UNKNOWN'
       END || ':END'
FROM gv$system_parameter
WHERE name = 'resource_limit';
