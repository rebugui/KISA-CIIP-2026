-- BEGIN HEADER
SET NOCOUNT ON;
SELECT 'CIIP:MSSQL:{CODE}:BEGIN';
SELECT CONCAT('CIIP:MSSQL:HOST:', CONVERT(nvarchar(128), SERVERPROPERTY('MachineName')), ':END');
SELECT CONCAT('CIIP:MSSQL:ADDRESS:', CONVERT(varchar(48), CONNECTIONPROPERTY('local_net_address')), ':END');
SELECT CONCAT('CIIP:MSSQL:PORT:', CONVERT(varchar(5), CONNECTIONPROPERTY('local_tcp_port')), ':END');
SELECT CONCAT('CIIP:MSSQL:DATABASE:', CONVERT(varchar(512), CONVERT(varbinary(256), DB_NAME()), 2), ':END');
-- END HEADER

-- BEGIN D01
SELECT 'CIIP:D01:' +
        CASE WHEN is_disabled = 1 THEN 'DISABLED'
             WHEN is_policy_checked = 0 THEN 'ACTIVE_POLICY_OFF'
             ELSE 'ACTIVE' END + ':END'
        FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
-- END D01

-- BEGIN D02
IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH accounts AS (
            SELECT name FROM sys.server_principals
            WHERE type IN ('S','U','G','E','X') AND is_disabled = 0
        )
        SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END') FROM accounts
        UNION ALL
        SELECT CONCAT('CIIP:D02:ACCOUNT:', name, ':END') FROM accounts
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;
-- END D02

-- BEGIN D03
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D03:', COUNT(*), ':',
            COUNT(CASE WHEN is_policy_checked = 0 THEN 1 END), ':',
            COUNT(CASE WHEN is_expiration_checked = 0 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
-- END D03

-- BEGIN D04
IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
        WITH seeds AS (
            SELECT m.member_principal_id AS id, CAST(CONCAT('ROLE:', r.name) AS nvarchar(160)) AS kind
            FROM sys.server_role_members m
            JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
            WHERE r.type = 'R' AND r.is_fixed_role = 1
              AND r.name IN ('sysadmin','securityadmin','serveradmin','setupadmin',
                             'processadmin','diskadmin','dbcreator','bulkadmin')
            UNION
            SELECT grantee_principal_id, CAST('SYSTEM:CONTROL SERVER' AS nvarchar(160))
            FROM sys.server_permissions
            WHERE class = 100 AND permission_name = 'CONTROL SERVER' AND state IN ('G', 'W')
        ), members AS (
            SELECT id, kind FROM seeds
            UNION ALL
            SELECT m.member_principal_id, parent.kind FROM sys.server_role_members m
            JOIN members parent ON parent.id = m.role_principal_id
        ), grants AS (
            SELECT DISTINCT p.name, m.kind FROM members m
            JOIN sys.server_principals p ON p.principal_id = m.id
        )
        SELECT CONCAT('CIIP:D04:COUNT:', COUNT(*), ':END') FROM grants
        UNION ALL
        SELECT CONCAT('CIIP:D04:GRANT:', name, '|', kind, ':END') FROM grants
        WHERE name NOT LIKE '%' + CHAR(10) + '%' AND name NOT LIKE '%' + CHAR(13) + '%';
    END;
-- END D04

-- BEGIN D05
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D05:', COUNT(*), ':',
               COUNT(CASE WHEN is_policy_checked = 0 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
-- END D05

-- BEGIN D08
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D08:', COUNT(*), ':',
            COUNT(CASE WHEN SUBSTRING(password_hash,1,1) IN (0x02,0x03) THEN 1 END), ':',
            COUNT(CASE WHEN SUBSTRING(password_hash,1,1) = 0x01 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
-- END D08

-- BEGIN D09
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D09:', COUNT(*), ':',
               COUNT(CASE WHEN is_policy_checked = 0 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
-- END D09

-- BEGIN D10
SELECT CONCAT('CIIP:D10:', COUNT(*), ':',
        COUNT(CASE WHEN ip_address IN ('0.0.0.0', '::') THEN 1 END), ':END')
        FROM sys.dm_tcp_listener_states WHERE type = 0 AND state = 0;
-- END D10

-- BEGIN D11
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D11:', COUNT(*), ':',
            COUNT(CASE WHEN principal.name IN ('public', 'guest') THEN 1 END), ':END')
        FROM sys.database_permissions AS permission
        JOIN sys.database_principals AS principal
            ON principal.principal_id = permission.grantee_principal_id
        JOIN sys.system_objects AS object
            ON object.object_id = permission.major_id
        WHERE permission.class = 1 AND permission.state IN ('G', 'W')
            AND permission.permission_name IN ('SELECT', 'EXECUTE')
            AND object.schema_id = SCHEMA_ID('sys');
-- END D11

-- BEGIN D16
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D16:', CONVERT(int, SERVERPROPERTY('IsIntegratedSecurityOnly')),
            ':', is_disabled, ':', is_policy_checked, ':END')
        FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
-- END D16

-- BEGIN D17
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D17:',
            COUNT(CASE WHEN permission_name = 'VIEW SERVER SECURITY AUDIT' THEN 1 END), ':',
            COUNT(CASE WHEN permission_name = 'CONTROL SERVER' THEN 1 END), ':',
            COUNT(CASE WHEN permission_name = 'ALTER ANY SERVER AUDIT' THEN 1 END), ':',
            COUNT(CASE WHEN principal.type = 'R' THEN 1 END), ':END')
        FROM sys.server_permissions AS permission
        JOIN sys.server_principals AS principal ON principal.principal_id = permission.grantee_principal_id
        WHERE permission.class = 100 AND permission.state IN ('G','W')
          AND permission.permission_name IN ('VIEW SERVER SECURITY AUDIT', 'CONTROL SERVER', 'ALTER ANY SERVER AUDIT');
-- END D17

-- BEGIN D18
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D18:',
            COUNT(CASE WHEN permission.class = 1 AND object.is_ms_shipped = 0 THEN 1 END), ':',
            COUNT(CASE WHEN permission.class = 3 THEN 1 END), ':',
            COUNT(CASE WHEN permission.class = 0 AND permission.permission_name <> 'CONNECT' THEN 1 END),
            ':END')
        FROM sys.database_permissions AS permission
        LEFT JOIN sys.objects AS object ON permission.class = 1 AND object.object_id = permission.major_id
        WHERE permission.class IN (0,1,3) AND permission.state IN ('G','W')
            AND permission.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public');
-- END D18

-- BEGIN D20
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D20:', COUNT(*), ':',
            COUNT(CASE WHEN COALESCE(object.principal_id, schema_owner.principal_id)
                            <> DATABASE_PRINCIPAL_ID(N'dbo') THEN 1 END), ':END')
        FROM sys.objects AS object
        JOIN sys.schemas AS schema_owner ON schema_owner.schema_id = object.schema_id
        WHERE object.is_ms_shipped = 0;
-- END D20

-- BEGIN D21
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D21:',
            (SELECT COUNT(*) FROM sys.server_permissions AS permission
             JOIN sys.server_principals AS grantee
                ON grantee.principal_id = permission.grantee_principal_id
             WHERE permission.state = 'W' AND grantee.type <> 'R'), ':',
            (SELECT COUNT(*) FROM sys.database_permissions AS permission
             JOIN sys.database_principals AS grantee
                ON grantee.principal_id = permission.grantee_principal_id
             WHERE permission.state = 'W' AND grantee.type <> 'R'), ':END');
-- END D21

-- BEGIN D23
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D23:', CONVERT(int, value_in_use), ':',
            CASE WHEN EXISTS (
                SELECT 1 FROM sys.database_permissions
                WHERE class = 1 AND major_id = OBJECT_ID(N'sys.xp_cmdshell')
                    AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public')
                    AND permission_name = 'EXECUTE' AND state IN ('G','W')
            ) THEN 1 ELSE 0 END, ':END')
        FROM sys.configurations WHERE name = 'xp_cmdshell';
-- END D23

-- BEGIN D24
IF IS_SRVROLEMEMBER('sysadmin') = 1
        WITH registry AS (
            SELECT object_id FROM sys.system_objects
            WHERE type = 'X' AND (name LIKE 'xp[_]reg%' OR name LIKE 'xp[_]instance[_]reg%')
        )
        SELECT CONCAT('CIIP:D24:', (SELECT COUNT(*) FROM registry), ':', COUNT(*), ':',
            (SELECT COUNT(*) FROM sys.database_permissions
             WHERE state IN ('G','W') AND permission_name IN ('EXECUTE','CONTROL')
                AND (class = 0 OR (class = 3 AND major_id = SCHEMA_ID(N'sys')))
                AND grantee_principal_id IN (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'))), ':END')
        FROM registry
        JOIN sys.database_permissions AS permission ON permission.major_id = registry.object_id
        WHERE permission.class = 1 AND permission.permission_name = 'EXECUTE'
            AND permission.state IN ('G','W') AND permission.grantee_principal_id IN
            (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'));
-- END D24

-- BEGIN D25
SELECT CONCAT('CIIP:D25:', CONVERT(varchar(128), SERVERPROPERTY('ProductVersion')), ':END');
-- END D25

-- BEGIN D26
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D26:', COUNT(*), ':',
            COUNT(CASE WHEN audit.is_state_enabled = 1 THEN 1 END), ':',
            COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1 THEN 1 END),
            ':', (SELECT COUNT(*) FROM sys.server_audit_specifications AS spec
                JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
                JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
                WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1),
            ':', (SELECT COUNT(*) FROM sys.database_audit_specifications AS spec
                JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
                JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
                WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1),
            ':', COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1
                AND audit.predicate IS NOT NULL THEN 1 END),
            ':END')
        FROM sys.server_audits AS audit
        LEFT JOIN sys.dm_server_audit_status AS runtime ON runtime.audit_id = audit.audit_id;
-- END D26

-- Report display only: the names behind the counts above. They never change a result.

-- BEGIN D03 NAMES
SELECT CONCAT('CIIP:NAME:', name, ' (is_policy_checked=', CONVERT(int, is_policy_checked), ', is_expiration_checked=',
    CONVERT(int, is_expiration_checked), '):END') AS Line
FROM sys.sql_logins WHERE is_disabled = 0 AND (is_policy_checked = 0 OR is_expiration_checked = 0);
-- END D03 NAMES

-- BEGIN D05 NAMES
SELECT CONCAT('CIIP:NAME:', name, ' (is_policy_checked=0):END') AS Line
FROM sys.sql_logins WHERE is_disabled = 0 AND is_policy_checked = 0;
-- END D05 NAMES

-- BEGIN D09 NAMES
SELECT CONCAT('CIIP:NAME:', name, ' (is_policy_checked=0):END') AS Line
FROM sys.sql_logins WHERE is_disabled = 0 AND is_policy_checked = 0;
-- END D09 NAMES

-- BEGIN D08 NAMES
-- Only the format version, never the verifier.
SELECT CONCAT('CIIP:NAME:', name, ' (version ', CONVERT(int, SUBSTRING(password_hash,1,1)), '):END') AS Line
FROM sys.sql_logins WHERE is_disabled = 0 AND (password_hash IS NULL OR SUBSTRING(password_hash,1,1) NOT IN (0x02,0x03));
-- END D08 NAMES

-- BEGIN D10 NAMES
SELECT CONCAT('CIIP:NAME:', ip_address, ' port ', port, ':END') AS Line
FROM sys.dm_tcp_listener_states WHERE type = 0 AND state = 0;
-- END D10 NAMES

-- BEGIN D11 NAMES
WITH grants AS (
    SELECT principal.name COLLATE DATABASE_DEFAULT AS grantee,
        permission.permission_name COLLATE DATABASE_DEFAULT AS granted, object.name COLLATE DATABASE_DEFAULT AS object_name
    FROM sys.database_permissions AS permission
    JOIN sys.database_principals AS principal ON principal.principal_id = permission.grantee_principal_id
    JOIN sys.system_objects AS object ON object.object_id = permission.major_id
    WHERE permission.class = 1 AND permission.state IN ('G', 'W')
        AND permission.permission_name IN ('SELECT', 'EXECUTE') AND object.schema_id = SCHEMA_ID('sys')
)
-- public holds thousands of default grants, so only its totals are listed.
SELECT CONCAT('CIIP:NAME:', grantee, ' ', granted, ' (', COUNT(*), '):END') AS Line FROM grants WHERE grantee = 'public' GROUP BY grantee, granted
UNION ALL
SELECT CONCAT('CIIP:NAME:', grantee, ' ', granted, ' sys.', object_name, ':END') FROM grants WHERE grantee <> 'public';
-- END D11 NAMES

-- BEGIN D17 NAMES
SELECT CONCAT('CIIP:NAME:', principal.name COLLATE DATABASE_DEFAULT, ' ', permission.permission_name COLLATE DATABASE_DEFAULT, ':END') AS Line
FROM sys.server_permissions AS permission
JOIN sys.server_principals AS principal ON principal.principal_id = permission.grantee_principal_id
WHERE permission.class = 100 AND permission.state IN ('G','W')
    AND permission.permission_name IN ('VIEW SERVER SECURITY AUDIT', 'CONTROL SERVER', 'ALTER ANY SERVER AUDIT');
-- END D17 NAMES

-- BEGIN D18 NAMES
SELECT CONCAT('CIIP:NAME:', permission.permission_name COLLATE DATABASE_DEFAULT, ' ',
    CASE permission.class WHEN 1 THEN CONCAT(SCHEMA_NAME(object.schema_id), '.', object.name)
        WHEN 3 THEN CONCAT('SCHEMA ', SCHEMA_NAME(permission.major_id)) ELSE 'DATABASE' END COLLATE DATABASE_DEFAULT, ':END') AS Line
FROM sys.database_permissions AS permission
LEFT JOIN sys.objects AS object ON permission.class = 1 AND object.object_id = permission.major_id
WHERE permission.state IN ('G','W') AND permission.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public')
    AND ((permission.class = 1 AND object.is_ms_shipped = 0) OR permission.class = 3
        OR (permission.class = 0 AND permission.permission_name <> 'CONNECT'));
-- END D18 NAMES

-- BEGIN D20 NAMES
SELECT CONCAT('CIIP:NAME:', schema_owner.name, '.', object.name, ' (',
    USER_NAME(COALESCE(object.principal_id, schema_owner.principal_id)), '):END') AS Line
FROM sys.objects AS object
JOIN sys.schemas AS schema_owner ON schema_owner.schema_id = object.schema_id
WHERE object.is_ms_shipped = 0
    AND COALESCE(object.principal_id, schema_owner.principal_id) <> DATABASE_PRINCIPAL_ID(N'dbo');
-- END D20 NAMES

-- BEGIN D21 NAMES
SELECT CONCAT('CIIP:NAME:', grantee.name COLLATE DATABASE_DEFAULT, ' ', permission.permission_name COLLATE DATABASE_DEFAULT, ' (server):END') AS Line
FROM sys.server_permissions AS permission
JOIN sys.server_principals AS grantee ON grantee.principal_id = permission.grantee_principal_id
WHERE permission.state = 'W' AND grantee.type <> 'R'
UNION ALL
SELECT CONCAT('CIIP:NAME:', grantee.name COLLATE DATABASE_DEFAULT, ' ', permission.permission_name COLLATE DATABASE_DEFAULT, ' ',
    CASE permission.class WHEN 1 THEN CONCAT(OBJECT_SCHEMA_NAME(permission.major_id), '.', OBJECT_NAME(permission.major_id))
        WHEN 3 THEN CONCAT('SCHEMA ', SCHEMA_NAME(permission.major_id)) ELSE permission.class_desc END COLLATE DATABASE_DEFAULT, ':END')
FROM sys.database_permissions AS permission
JOIN sys.database_principals AS grantee ON grantee.principal_id = permission.grantee_principal_id
WHERE permission.state = 'W' AND grantee.type <> 'R';
-- END D21 NAMES

-- BEGIN D23 NAMES
-- Direct members of sysadmin and the members of any server role inside it.
-- A login that may not see a member's name still sees its principal_id.
WITH members AS (
    SELECT m.member_principal_id AS id FROM sys.server_role_members AS m
    JOIN sys.server_principals AS r ON r.principal_id = m.role_principal_id
    WHERE r.type = 'R' AND r.name = 'sysadmin'
    UNION ALL
    SELECT m.member_principal_id FROM sys.server_role_members AS m
    JOIN members AS parent ON parent.id = m.role_principal_id
)
SELECT DISTINCT CONCAT('CIIP:NAME:', COALESCE(REPLACE(REPLACE(p.name, CHAR(13), ' '), CHAR(10), ' ') COLLATE DATABASE_DEFAULT,
    CONCAT('principal_id=', members.id)), ' (', COALESCE(p.type_desc COLLATE DATABASE_DEFAULT, 'name not visible'), CASE WHEN p.is_disabled = 1 THEN ', is_disabled=1' ELSE '' END, '):END') AS Line
FROM members LEFT JOIN sys.server_principals AS p ON p.principal_id = members.id;
-- END D23 NAMES

-- BEGIN D24 NAMES
SELECT CONCAT('CIIP:NAME:', USER_NAME(grantee_principal_id), ' ', permission_name COLLATE DATABASE_DEFAULT,
    CASE class WHEN 0 THEN ' DATABASE' ELSE ' SCHEMA sys' END, ':END') AS Line
FROM sys.database_permissions
WHERE state IN ('G','W') AND permission_name IN ('EXECUTE','CONTROL')
    AND (class = 0 OR (class = 3 AND major_id = SCHEMA_ID(N'sys')))
    AND grantee_principal_id IN (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'))
UNION ALL
SELECT CONCAT('CIIP:NAME:', USER_NAME(permission.grantee_principal_id), ' EXECUTE sys.', object.name, ':END')
FROM sys.system_objects AS object
JOIN sys.database_permissions AS permission ON permission.class = 1 AND permission.major_id = object.object_id
WHERE object.type = 'X' AND (object.name LIKE 'xp[_]reg%' OR object.name LIKE 'xp[_]instance[_]reg%')
    AND permission.permission_name = 'EXECUTE' AND permission.state IN ('G','W')
    AND permission.grantee_principal_id IN (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'));
-- END D24 NAMES

-- BEGIN D26 NAMES
-- The login auditing option of the server properties: 0 none, 1 success, 2 failure, 3 both.
DECLARE @level int;
EXEC master.dbo.xp_instance_regread N'HKEY_LOCAL_MACHINE', N'Software\Microsoft\MSSQLServer\MSSQLServer', N'AuditLevel', @level OUTPUT;
SELECT CONCAT('CIIP:NAME:', COALESCE(CONVERT(varchar(11), @level), 'NULL'), ':END') AS Line;
-- END D26 NAMES

-- BEGIN D21 REFERENCE
SET NOCOUNT ON;
SELECT CONCAT('CIIP:REF:DB ',name,' (',state_desc,CASE WHEN database_id=DB_ID() THEN ', selected' ELSE '' END,')') AS Line
FROM sys.databases ORDER BY database_id;
IF ISNULL(IS_SRVROLEMEMBER('sysadmin'),0) <> 1
    SELECT N'CIIP:REF:다른 DB 권한 확인 불가 (전체 가시성 미확인)' AS Line;
ELSE
BEGIN
    DECLARE @db sysname, @statement nvarchar(max);
    DECLARE ref_databases CURSOR LOCAL FAST_FORWARD FOR
        SELECT name FROM sys.databases WHERE database_id > 4 AND database_id <> DB_ID();
    OPEN ref_databases;
    FETCH NEXT FROM ref_databases INTO @db;
    WHILE @@FETCH_STATUS = 0
    BEGIN
        BEGIN TRY
            IF ISNULL(HAS_DBACCESS(@db),0) = 0
                SELECT CONCAT('CIIP:REF:',@db,N': 확인 불가') AS Line;
            ELSE
            BEGIN
                SET @statement = N'USE ' + QUOTENAME(@db) + N';
                    SELECT CONCAT(''CIIP:REF:'',DB_NAME(),'': '',u.name,'' '',p.permission_name,'' '',
                        CASE p.class WHEN 1 THEN CONCAT(OBJECT_SCHEMA_NAME(p.major_id),''.'',OBJECT_NAME(p.major_id),
                            CASE WHEN p.minor_id>0 THEN CONCAT(''.'',COL_NAME(p.major_id,p.minor_id)) END)
                        WHEN 3 THEN CONCAT(''SCHEMA '',SCHEMA_NAME(p.major_id))
                        ELSE CONCAT(p.class_desc,'' #'',p.major_id) END) AS Line
                    FROM sys.database_permissions p JOIN sys.database_principals u ON u.principal_id=p.grantee_principal_id
                    WHERE p.state=''W'';
                    IF @@ROWCOUNT=0 SELECT CONCAT(''CIIP:REF:'',DB_NAME(),N'': 없음'') AS Line;';
                EXEC sys.sp_executesql @statement;
            END
        END TRY
        BEGIN CATCH
            SELECT CONCAT('CIIP:REF:',@db,N': 확인 불가') AS Line;
        END CATCH;
        FETCH NEXT FROM ref_databases INTO @db;
    END
    CLOSE ref_databases;
    DEALLOCATE ref_databases;
END;
IF IS_SRVROLEMEMBER('sysadmin')=1
BEGIN
    DECLARE all_grants CURSOR LOCAL FAST_FORWARD FOR SELECT name FROM sys.databases ORDER BY database_id;
    OPEN all_grants;
    FETCH NEXT FROM all_grants INTO @db;
    WHILE @@FETCH_STATUS=0
    BEGIN
        BEGIN TRY
            SET @statement=N'USE '+QUOTENAME(@db)+N';
                SELECT CONCAT(''CIIP:REF:GRANTS / '',DB_NAME(),'' / '',p.class_desc,'' / '',
                    CASE p.class WHEN 1 THEN CONCAT(OBJECT_SCHEMA_NAME(p.major_id),''.'',OBJECT_NAME(p.major_id),
                        CASE WHEN p.minor_id>0 THEN CONCAT(''.'',COL_NAME(p.major_id,p.minor_id)) END)
                    WHEN 3 THEN SCHEMA_NAME(p.major_id) ELSE CONVERT(nvarchar(20),p.major_id) END,
                    '' / '',u.name,'' ('',u.type_desc,'') / Granted by '',USER_NAME(p.grantor_principal_id),
                    '' / '',p.state_desc,'' / '',p.permission_name) AS Line
                FROM sys.database_permissions p JOIN sys.database_principals u ON u.principal_id=p.grantee_principal_id;
                IF @@ROWCOUNT=0 SELECT CONCAT(''CIIP:REF:GRANTS / '',DB_NAME(),N'': 없음'') AS Line;';
            EXEC sys.sp_executesql @statement;
        END TRY
        BEGIN CATCH
            SELECT CONCAT('CIIP:REF:GRANTS / ',@db,N': 확인 불가') AS Line;
        END CATCH;
        FETCH NEXT FROM all_grants INTO @db;
    END
    CLOSE all_grants;
    DEALLOCATE all_grants;
END;
-- END D21 REFERENCE

-- BEGIN D25 REFERENCE
SELECT CONCAT('CIIP:REF:CU=',COALESCE(CONVERT(nvarchar(128),SERVERPROPERTY('ProductUpdateLevel')),N'확인 불가'),
              ', KB=',COALESCE(CONVERT(nvarchar(128),SERVERPROPERTY('ProductUpdateReference')),N'확인 불가')) AS Line;
-- END D25 REFERENCE

-- BEGIN SA REFERENCE
SELECT CONCAT('CIIP:REF:',name,' is_disabled=',is_disabled,' is_policy_checked=',is_policy_checked,
    ' is_expiration_checked=',is_expiration_checked) AS Line FROM sys.sql_logins WHERE principal_id=1;
-- END SA REFERENCE

-- BEGIN LOGINS REFERENCE
SELECT CONCAT('CIIP:REF:',name,' is_disabled=',is_disabled,' is_policy_checked=',is_policy_checked,
    ' is_expiration_checked=',is_expiration_checked) AS Line FROM sys.sql_logins ORDER BY name;
-- END LOGINS REFERENCE

-- BEGIN HASHES REFERENCE
SELECT CONCAT('CIIP:REF:',name,' / is_disabled=',is_disabled,' / ',COALESCE(CONVERT(varchar(520),CONVERT(varbinary(256),password_hash),1),N'값 없음 또는 조회 권한 없음')) AS Line
FROM sys.sql_logins ORDER BY name;
-- END HASHES REFERENCE

-- BEGIN D06 REFERENCE
SELECT CONCAT('CIIP:REF:',name,' is_disabled=',is_disabled,' PasswordLastSetTime=',
    COALESCE(CONVERT(nvarchar(30),CONVERT(datetime,LOGINPROPERTY(name,'PasswordLastSetTime')),126),N'확인 불가')) AS Line
FROM sys.sql_logins WHERE is_disabled=1;
-- END D06 REFERENCE

-- BEGIN D08 REFERENCE
SELECT CONCAT('CIIP:REF:ProductVersion=',SERVERPROPERTY('ProductVersion'),', ProductLevel=',SERVERPROPERTY('ProductLevel'),
    ', Edition=',SERVERPROPERTY('Edition')) AS Line;
-- END D08 REFERENCE

-- BEGIN D11 REFERENCE
SELECT CONCAT('CIIP:REF:',DB_NAME(),' / ',USER_NAME(grantee_principal_id),' / ',class_desc,' / ',
    CASE class WHEN 1 THEN CONCAT(OBJECT_SCHEMA_NAME(major_id),'.',OBJECT_NAME(major_id))
    WHEN 3 THEN SCHEMA_NAME(major_id) ELSE CONVERT(nvarchar(20),major_id) END,' / ',permission_name,' / ',state_desc) AS Line
FROM sys.database_permissions WHERE grantee_principal_id=DATABASE_PRINCIPAL_ID(N'public');
-- END D11 REFERENCE

-- BEGIN D13 REFERENCE
SET NOCOUNT ON;
DECLARE @dsn TABLE (dsn nvarchar(512), driver nvarchar(4000));
INSERT INTO @dsn EXEC master.dbo.xp_regenumvalues N'HKEY_LOCAL_MACHINE',N'SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources';
SELECT CONCAT('CIIP:REF:',dsn,' / ',driver) AS Line FROM @dsn;
-- END D13 REFERENCE

-- BEGIN D18 REFERENCE
SELECT CONCAT('CIIP:REF:',DB_NAME(),' / ',s.name,'.',o.name,' / ',USER_NAME(COALESCE(o.principal_id,s.principal_id))) AS Line
FROM sys.objects o JOIN sys.schemas s ON s.schema_id=o.schema_id WHERE s.name IN ('public','guest');
-- END D18 REFERENCE

-- BEGIN D23 REFERENCE
SELECT CONCAT('CIIP:REF:sysadmin / ',m.name,' / ',m.type_desc) AS Line FROM sys.server_role_members rm
JOIN sys.server_principals m ON m.principal_id=rm.member_principal_id
JOIN sys.server_principals r ON r.principal_id=rm.role_principal_id WHERE r.name='sysadmin'
UNION ALL
SELECT CONCAT('CIIP:REF:xp_cmdshell public / ',permission_name,' / ',state_desc) FROM sys.database_permissions
WHERE class=1 AND major_id=OBJECT_ID(N'sys.xp_cmdshell') AND grantee_principal_id=DATABASE_PRINCIPAL_ID(N'public');
-- END D23 REFERENCE

-- BEGIN D24 REFERENCE
SELECT CONCAT('CIIP:REF:',o.name,' / ',g.name,' / EXECUTE / ',COALESCE(p.state_desc,N'없음')) AS Line
FROM sys.system_objects o CROSS JOIN sys.database_principals g
LEFT JOIN sys.database_permissions p ON p.class=1 AND p.major_id=o.object_id
    AND p.grantee_principal_id=g.principal_id AND p.permission_name='EXECUTE'
WHERE g.name IN ('public','guest') AND o.type='X' AND (o.name LIKE 'xp[_]reg%' OR o.name LIKE 'xp[_]instance[_]reg%');
-- END D24 REFERENCE
