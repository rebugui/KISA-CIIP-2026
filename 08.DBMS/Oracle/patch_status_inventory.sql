WITH latest_actions AS (
    SELECT status,
           DENSE_RANK() OVER (PARTITION BY patch_uid ORDER BY action_time DESC NULLS LAST, install_id DESC) AS latest
    FROM dba_registry_sqlpatch
)
SELECT 'CIIP:D25:PATCH:' ||
       COUNT(CASE WHEN latest = 1 AND (status IS NULL OR status <> 'SUCCESS') THEN 1 END) || ':END'
FROM latest_actions;
