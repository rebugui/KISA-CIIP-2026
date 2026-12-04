import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:DBMS_RUNALL_MODE = '1'
$env:COMPUTERNAME = 'fixture'
function Get-Service {
    foreach ($name in ($env:TEST_SERVICES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}
function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    if ($ServerInstance -ne 'fixture\AUDIT' -or $Database -ne 'master' -or
        $Query -notmatch 'sys.server_role_members') { throw 'Unexpected grant query' }
    $env:TEST_CATALOG_QUERIED = '1'
    [pscustomobject]@{ AccountName = 'sa'; GrantKind = 'ROLE:sysadmin'; TotalGrants = $env:TEST_TOTAL }
    [pscustomobject]@{ AccountName = 'TestService'; GrantKind = 'SYSTEM:CONTROL SERVER'; TotalGrants = $env:TEST_TOTAL }
}
$record = @(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    verdict = $record.final_result
    evidence = $record.command_result
    queried = $env:TEST_CATALOG_QUERIED
} | ConvertTo-Json -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-04 checks")
class MssqlD04PowerShellTests(unittest.TestCase):
    def test_inventory_and_approvals_determine_verdict(self):
        approved = "sa|ROLE:sysadmin\nTestService|SYSTEM:CONTROL SERVER\n"
        for services, total, contents, verdict, queried, excess in (
            ("MSSQL$AUDIT", "2", approved, "GOOD", True, 0),
            ("MSSQL$AUDIT", "2", "sa|ROLE:sysadmin\n", "VULNERABLE", True, 1),
            ("MSSQL$AUDIT", "2", "invalid approval", "MANUAL", False, None),
            ("MSSQL$AUDIT", "3", approved, "MANUAL", True, None),
            ("MSSQLSERVER,MSSQL$AUDIT", "2", approved, "MANUAL", False, None),
            ("SQLBrowser", "2", approved, "MANUAL", False, None),
        ):
            with self.subTest(services=services, total=total, contents=contents), tempfile.TemporaryDirectory() as tmp:
                policy = Path(tmp) / "approved.txt"
                policy.write_text(contents, encoding="utf-8")
                env = dict(os.environ, TEST_SERVICES=services, TEST_TOTAL=total,
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D04_check.ps1"),
                           CIIP_MSSQL_APPROVED_ADMIN_GRANTS=str(policy))
                env.pop("TEST_CATALOG_QUERIED", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(bool(result["queried"]), queried)
                expected = "" if excess is None else f"관리자 권한 2건, 미승인 권한 {excess}건"
                self.assertEqual(result["evidence"], expected)
