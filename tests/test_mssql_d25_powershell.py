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
$global:versionCalls = 0
$global:observedServer = $null

function Get-Service {
    foreach ($name in ($env:TEST_SERVICES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}

function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    $global:versionCalls++
    $global:observedServer = $ServerInstance
    if ($Database -ne 'master' -or $Query -notmatch '^SELECT SERVERPROPERTY') {
        throw 'Unexpected query'
    }
    if ($env:TEST_RESPONSE -eq 'failure') {
        throw 'Fixture connection failure'
    }
    if ($env:TEST_RESPONSE -ne 'empty') {
        [pscustomobject]@{
            ProductVersion = $env:TEST_RESPONSE
            ProductLevel = 'RTM'
            Edition = 'Developer Edition'
        }
    }
}

$record = @(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    verdict = $record.final_result
    evidence = $record.command_result
    calls = $global:versionCalls
    server = $global:observedServer
} | ConvertTo-Json -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-25 checks")
class MssqlD25PowerShellTests(unittest.TestCase):
    def test_version_evidence_and_query_count(self):
        scenarios = (
            ("MSSQLSERVER,SQLBrowser", "16.0.4325.4", "fixture", True),
            ("MSSQL$AUDIT", "16.0.4325.4", r"fixture\AUDIT", True),
            ("MSSQLSERVER", "empty", "fixture", False),
            ("MSSQLSERVER", "malformed", "fixture", False),
            ("MSSQLSERVER", "failure", "fixture", False),
            ("SQLBrowser", "16.0.4325.4", None, False),
            ("MSSQLSERVER,MSSQL$AUDIT", "16.0.4325.4", None, False),
        )
        for services, response, instance, verified in scenarios:
            with self.subTest(services=services, response=response):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, TEST_SERVICES=services, TEST_RESPONSE=response,
                             TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D25_check.ps1")),
                    capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["verdict"], "MANUAL")
                self.assertEqual(result["calls"], int(instance is not None))
                self.assertEqual(result["server"], instance)
                if verified:
                    self.assertIn(response, result["evidence"])
                    self.assertIn("RTM", result["evidence"])
                    self.assertIn("Developer Edition", result["evidence"])
                else:
                    self.assertFalse(result["evidence"])
