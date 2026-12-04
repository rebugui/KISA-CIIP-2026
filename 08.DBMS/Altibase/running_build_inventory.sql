-- Run in a read-only session on the same Altibase instance being inspected.
SELECT 'CIIP:D25:RUNNING:' || TRIM(PRODUCT_VERSION) || ':END' AS CIIP_EVIDENCE
FROM V$VERSION;
