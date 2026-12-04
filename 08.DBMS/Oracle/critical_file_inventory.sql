WITH files AS (
    SELECT 'REDO' AS kind, member AS path FROM v$logfile
    UNION ALL
    SELECT 'CONTROL', name FROM v$controlfile
    UNION ALL
    SELECT 'PASSWORD', file_name FROM v$passwordfile_info WHERE file_name IS NOT NULL
    UNION ALL
    SELECT 'SPFILE', value FROM v$parameter WHERE name = 'spfile' AND value IS NOT NULL
)
SELECT 'CIIP:D14:HOST:' || SYS_CONTEXT('USERENV', 'SERVER_HOST') || ':END' FROM dual
UNION ALL
SELECT 'CIIP:D14:COUNT:' || COUNT(*) || ':END' FROM files
UNION ALL
SELECT 'CIIP:D14:FILE:' || kind || ':' || path || ':END' FROM files;
