-- Execute with full catalog visibility. Reports owners of grantable object types.
WITH object_owner_ids AS (
    SELECT USER_ID FROM SYSTEM_.SYS_TABLES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_PROCEDURES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_PACKAGES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_DIRECTORIES_
    UNION SELECT USER_ID FROM SYSTEM_.SYS_LIBRARIES_
), object_owners AS (
    SELECT DISTINCT u.USER_NAME AS owner_name
    FROM object_owner_ids o
    LEFT JOIN SYSTEM_.SYS_USERS_ u ON u.USER_ID = o.USER_ID
)
SELECT 'CIIP:D20:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE FROM object_owners
UNION ALL
SELECT 'CIIP:D20:ACCOUNT:' || owner_name || ':END' FROM object_owners;
