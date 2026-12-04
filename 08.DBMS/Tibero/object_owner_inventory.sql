-- Execute with full DBA catalog visibility. Reports actual object owners.
WITH object_owners AS (
    SELECT DISTINCT OWNER AS owner_name FROM DBA_OBJECTS
)
SELECT 'CIIP:D20:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM object_owners
UNION ALL
SELECT 'CIIP:D20:ACCOUNT:' || owner_name || ':END' FROM object_owners;
