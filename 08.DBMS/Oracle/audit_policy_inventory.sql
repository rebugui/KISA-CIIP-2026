WITH enabled AS (
    SELECT DISTINCT p.policy_name, p.audit_option, e.success, e.failure
    FROM audit_unified_policies p
    JOIN audit_unified_enabled_policies e ON e.policy_name = p.policy_name
    WHERE e.enabled_option = 'BY USER' AND e.entity_name = 'ALL USERS'
      AND NVL(p.audit_condition, 'NONE') = 'NONE'
      AND NVL(p.object_schema, 'NONE') = 'NONE' AND NVL(p.object_name, 'NONE') = 'NONE'
      AND NOT EXISTS (
          SELECT 1 FROM audit_unified_enabled_policies x
          WHERE x.policy_name = e.policy_name AND x.enabled_option = 'EXCEPT USER'
      )
)
SELECT 'CIIP:D26:MODE:' || COUNT(*) || ':END'
FROM v$option WHERE parameter = 'Unified Auditing' AND value = 'TRUE'
UNION ALL
SELECT 'CIIP:D26:COUNT:' || COUNT(*) || ':END' FROM enabled
UNION ALL
SELECT 'CIIP:D26:RULE:' || policy_name || '|' || audit_option || '|' || success || '|' || failure || ':END'
FROM enabled;
