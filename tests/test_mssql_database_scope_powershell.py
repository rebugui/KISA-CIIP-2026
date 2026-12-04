import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPTS = Path(__file__).resolve().parents[1] / "08.DBMS" / "MSSQL"
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:DBMS_RUNALL_MODE = '1'
$env:COMPUTERNAME = 'fixture'
$env:CIIP_MSSQL_DATABASE = 'app db'
function Get-Service {
    foreach ($name in ($env:TEST_SERVICES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}
function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    Write-Host 'SQL fixture called'
    if ($ServerInstance -ne $env:TEST_SERVER) { throw 'Wrong server instance' }
    $expectedDatabase = if ($env:TEST_ITEM -eq '17') { 'master' } else { 'app db' }
    if ($Database -ne $expectedDatabase) { throw 'Wrong database' }
    if ($Query -eq 'SELECT 1') { return 1 }
    if ($Query -notmatch 'IS_SRVROLEMEMBER') { throw 'Missing visibility check' }
    if ($env:TEST_FAILURE -eq '1') { throw 'Catalog unavailable' }
    if ($env:TEST_FAILURE -eq 'empty') { return }
    if ($env:TEST_ITEM -eq '17' -and $Query -match 'VIEW SERVER SECURITY AUDIT') {
        return [pscustomobject]@{ AuditReaders = 1; ServerControllers = 1; AuditEditors = 0; RoleGrants = 1; EnabledAudits = 0 }
    }
    if ($env:TEST_ITEM -eq '20' -and $Query -match 'COALESCE\(o.principal_id, s.principal_id\)') {
        return [pscustomobject]@{ schema_name = 'app'; object_name = 'records'; owner = 'owner' }
    }
    if ($env:TEST_ITEM -eq '21' -and $Query -match 'sys.server_permissions' -and
        $Query -match 'sys.database_permissions' -and $Query -match "grantee.type <> 'R'") {
        return [pscustomobject]@{ ServerGrants = 1; DatabaseGrants = 0 }
    }
    throw 'Unexpected catalog query'
}
& $env:TEST_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for SQL Server scope checks")
class SqlServerDatabaseScopePowerShellTests(unittest.TestCase):
    def test_app_database_catalog_and_failed_query(self):
        for item, services, server, verdict, evidence in (
            ("17", "MSSQL$AUDIT", r"fixture\AUDIT", "MANUAL", "서버 역할에 부여 1건"),
            ("17", "SQLBrowser", "", "MANUAL", ""),
            ("20", "MSSQLSERVER,SQLBrowser", "fixture", "MANUAL", "app.records"),
            ("21", "MSSQL$AUDIT,SQLBrowser", r"fixture\AUDIT", "MANUAL", "서버 1건, 선택한 데이터베이스 0건"),
            ("21", "MSSQLSERVER", "fixture", "MANUAL", ""),
            ("20", "SQLBrowser", "", "MANUAL", ""),
            ("21", "MSSQLSERVER,MSSQL$AUDIT", "", "MANUAL", ""),
        ):
            with self.subTest(item=item, services=services, verdict=verdict):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, TEST_SCRIPT=str(SCRIPTS / f"D{item}_check.ps1"),
                             TEST_ITEM=item, TEST_FAILURE=str(int(not evidence)),
                             TEST_SERVICES=services, TEST_SERVER=server),
                    capture_output=True, text=True, check=True, timeout=20,
                )
                output = run.stdout
                record, _ = json.JSONDecoder().raw_decode(output[output.index("{"):])
                self.assertEqual(record["final_result"], verdict)
                self.assertEqual("SQL fixture called" in output, bool(server))
                if evidence:
                    self.assertIn(evidence, record["command_result"])

    def test_audit_catalog_unavailable(self):
        for response in ("1", "empty"):
            with self.subTest(response=response):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, TEST_SCRIPT=str(SCRIPTS / "D17_check.ps1"),
                             TEST_ITEM="17", TEST_FAILURE=response,
                             TEST_SERVICES="MSSQLSERVER", TEST_SERVER="fixture"),
                    capture_output=True, text=True, check=True, timeout=20,
                )
                record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                self.assertIn("SQL fixture called", run.stdout)
                self.assertEqual(record["final_result"], "MANUAL")
                self.assertIn("조회할 수 없습니다", record["inspection"]["summary"])
                self.assertFalse(record["command_result"])
