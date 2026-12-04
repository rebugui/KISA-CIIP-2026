-- Capture the complete result in the authorized database session.
SELECT 'CIIP:D02:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':END' AS CIIP_EVIDENCE
FROM DBA_USERS
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || USERNAME || ':END'
FROM DBA_USERS;
