-- SYSTEM_ owns the system catalog and cannot open a normal database session.
-- DBA_USERS_.PASSWORD_REUSE_TIME is unused. Read elapsed days from SYS_PASSWORD_LIMITS_.
-- A user may have another password limit enabled while reuse remains unrestricted.
SELECT 'CIIP:D05:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN u.PASSWORD_LIMIT_FLAG = 'T' AND (
                                     u.PASSWORD_REUSE_MAX BETWEEN 1 AND 1000 OR EXISTS (
                                         SELECT 1 FROM SYSTEM_.SYS_PASSWORD_LIMITS_ p
                                         WHERE p.USER_NAME = u.USER_NAME
                                           AND CASE WHEN REGEXP_LIKE(TRIM(p.PASSWORD_REUSE_TIME), '^[0-9][0-9]* day$')
                                                    THEN TO_NUMBER(SUBSTR(TRIM(p.PASSWORD_REUSE_TIME), 1,
                                                                         LENGTH(TRIM(p.PASSWORD_REUSE_TIME)) - 4))
                                               END BETWEEN 1 AND 3650
                                     )) THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN u.ACCOUNT_LOCK = 'N' AND (
                                     u.PASSWORD_LIMIT_FLAG = 'F' OR
                                     (u.PASSWORD_LIMIT_FLAG = 'T' AND u.PASSWORD_REUSE_MAX = 0 AND EXISTS (
                                         SELECT 1 FROM SYSTEM_.SYS_PASSWORD_LIMITS_ p
                                         WHERE p.USER_NAME = u.USER_NAME
                                         GROUP BY p.USER_NAME
                                         HAVING COUNT(*) = 1 AND MAX(TRIM(p.PASSWORD_REUSE_TIME)) = 'unlimited'
                                     ))) THEN 1 END))) || ':END' AS CIIP_EVIDENCE
FROM SYSTEM_.DBA_USERS_ u
WHERE u.USER_TYPE = 'U' AND u.USER_NAME <> 'SYSTEM_';
