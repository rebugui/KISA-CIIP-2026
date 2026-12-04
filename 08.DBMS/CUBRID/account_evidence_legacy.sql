-- KISA CIIP 2026 CUBRID 10.2 and 11.0 account evidence for D-01, D-02, D-04, and D-18.
-- Run with csql in read-only mode using an authorized catalog account.
-- Compare the D-02 and D-04 account names with the approved account inventory.

SELECT 'D-01' AS item_id, name AS account_name,
       CASE WHEN CURRENT_USER = 'DBA' AND password IS NULL THEN 'NO_PASSWORD'
            ELSE 'REVIEW_INITIAL_PASSWORD_AND_POLICY' END AS evidence
FROM db_user
WHERE name IN ('DBA', 'PUBLIC')
ORDER BY name;

SELECT 'D-02' AS item_id, name AS account_name,
       'REVIEW_ACCOUNT_NECESSITY' AS evidence
FROM db_user
ORDER BY name;

SELECT 'D-02', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM db_user;

-- Use derived tables because CUBRID 10.0 does not support WITH.
SELECT 'D-04' AS item_id, name AS account_name, 'REVIEW_DBA_AUTHORIZATION' AS evidence
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users
UNION ALL
SELECT 'D-04', 'ACCOUNT_COUNT', CAST(COUNT(*) AS VARCHAR(20))
FROM (
    SELECT a.name FROM db_user a, TABLE(a.groups) AS t(role_obj)
    WHERE role_obj.name = 'DBA'
    UNION
    SELECT name FROM db_user WHERE name = 'DBA'
) authorized_users;

SELECT 'D-18' AS item_id, 'PUBLIC_DBA_ROLE' AS check_name,
       CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END AS observed_count
FROM db_user a, TABLE(a.groups) AS t(role_obj)
WHERE a.name = 'PUBLIC' AND role_obj.name = 'DBA'
UNION ALL
SELECT 'D-18', 'PUBLIC_TABLE_GRANTS', CASE WHEN CURRENT_USER = 'DBA' THEN COUNT(*) ELSE -1 END
FROM db_auth a
WHERE a.grantee_name = 'PUBLIC'
  AND NOT EXISTS (
      SELECT 1 FROM db_class c
      WHERE c.class_name = a.class_name
        AND c.is_system_class = 'YES'
  );
