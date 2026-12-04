-- Read-only evidence. Select no credential columns.
SELECT USERNAME, ACCOUNT_STATUS, PROFILE
FROM DBA_USERS
ORDER BY USERNAME;
