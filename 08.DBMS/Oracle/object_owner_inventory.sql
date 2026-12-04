WITH object_owners AS (
    SELECT DISTINCT owner
    FROM dba_objects
    WHERE oracle_maintained <> 'Y' OR owner IN ('SYS', 'SYSTEM')
)
SELECT 'CIIP:D20:COUNT:' || COUNT(*) || ':END' FROM object_owners
UNION ALL
SELECT 'CIIP:D20:ACCOUNT:' || owner || ':END' FROM object_owners;
