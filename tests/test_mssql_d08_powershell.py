import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$ErrorActionPreference = 'Stop'
$env:DBMS_RUNALL_MODE = '1'
$env:COMPUTERNAME = 'fixture'

function Get-Service {
    foreach ($name in ($env:TEST_SERVICE_NAMES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}

function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    $env:TEST_OBSERVED_SERVER = $ServerInstance
    if ($Database -ne 'master' -or $Query -notmatch 'sys.sql_logins') {
        throw 'Unexpected query'
    }
    if ($env:TEST_COUNTS) {
        $total, $strong, $weak = $env:TEST_COUNTS -split ','
        [pscustomobject]@{ Total = $total; Strong = $strong; Weak = $weak }
    }
}

$record = @(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    verdict = $record.final_result
    server = $env:TEST_OBSERVED_SERVER
} | ConvertTo-Json -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-08 checks")
class MssqlD08PowerShellTests(unittest.TestCase):
    def test_verifier_counts_and_instance_selection(self):
        scenarios = (
            ("MSSQLSERVER", "1,1,0", "GOOD", "fixture"),
            ("MSSQL$AUDIT", "2,1,1", "VULNERABLE", r"fixture\AUDIT"),
            ("MSSQLSERVER", "2,1,0", "MANUAL", "fixture"),
            ("MSSQLSERVER", "", "MANUAL", "fixture"),
            ("MSSQLSERVER,MSSQL$AUDIT", "1,1,0", "MANUAL", None),
            ("SQLBrowser", "1,1,0", "MANUAL", None),
        )
        for services, counts, verdict, instance in scenarios:
            with self.subTest(services=services, counts=counts):
                env = dict(os.environ, TEST_SERVICE_NAMES=services, TEST_COUNTS=counts,
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D08_check.ps1"))
                env.pop("TEST_OBSERVED_SERVER", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result, {"verdict": verdict, "server": instance})
