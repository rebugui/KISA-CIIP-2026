-- Run with complete mysql.user visibility. Do not export credential data.
SELECT CONCAT('CIIP:D02:COUNT:', COUNT(*), ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
UNION ALL
SELECT CONCAT('CIIP:D02:ACCOUNT:', User, '@', Host, ':END')
FROM mysql.user WHERE User NOT IN ('mysql.sys','mysql.session','mysql.infoschema');
