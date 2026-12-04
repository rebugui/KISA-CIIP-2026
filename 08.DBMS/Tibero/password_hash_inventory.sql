-- Execute on each target instance in a session with full catalog visibility.
-- Export only the framed aggregate rows. Never export password values.
SELECT 'CIIP:D08:LEVEL:' || TRIM(VALUE) || ':END' AS CIIP_EVIDENCE
FROM VT_PARAMETER WHERE NAME = '_CRYPTO_LEVEL';

SELECT 'CIIP:D08:COUNT:' || TRIM(TO_CHAR(COUNT(*))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN PASSWORD = 'SHADOW PASSWORD' THEN 1 END))) || ':' ||
       TRIM(TO_CHAR(COUNT(CASE WHEN PASSWORD IS NOT NULL
                                   AND PASSWORD <> 'SHADOW PASSWORD' THEN 1 END))) || ':END'
       AS CIIP_EVIDENCE
FROM DBA_USERS;

-- Separate storage-encryption evidence from the KISA Tibero example.
SELECT "TS#", ENCRYPTIONALG, ENCRYPTEDTS FROM V$ENCRYPTED_TABLESPACES;
