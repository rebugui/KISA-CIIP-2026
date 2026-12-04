-- Run in a read-only session on the same Tibero instance being inspected.
SELECT 'CIIP:D25:RUNNING:' || TRIM(VALUE) || ':END' AS CIIP_EVIDENCE
FROM V$VERSION
WHERE NAME = 'BUILD_NUMBER';
