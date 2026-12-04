-- SYSTEM_ owns the system catalog and cannot open a normal database session.
-- Altibase 7.3. Export only counts, with no account or password values.
SELECT 'CIIP:D09:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN PASSWORD_LIMIT_FLAG = 'T'
                                 AND FAILED_LOGIN_ATTEMPTS BETWEEN 1 AND 1000 THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN (PASSWORD_LIMIT_FLAG = 'T' AND FAILED_LOGIN_ATTEMPTS = 0)
                                  OR (PASSWORD_LIMIT_FLAG = 'F' AND ACCOUNT_LOCK = 'N')
                               THEN 1 END))) || ':END'
       AS CIIP_EVIDENCE
FROM SYSTEM_.DBA_USERS_
WHERE USER_TYPE = 'U' AND USER_NAME <> 'SYSTEM_';
