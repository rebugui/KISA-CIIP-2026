import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:DBMS_RUNALL_MODE = '1'
function Get-CimInstance {
    param($ClassName, $Filter, $ErrorAction)
    if ($ClassName -eq 'Win32_Service') {
        foreach ($item in ($env:TEST_SERVICES | ConvertFrom-Json)) { $item }
    } elseif ($ClassName -eq 'Win32_Process' -and $Filter -eq 'ProcessId = 41') {
        [pscustomobject]@{ Name = $env:TEST_PROCESS_NAME; ProcessId = 41 }
    }
}
function Invoke-CimMethod {
    param($InputObject, $MethodName, $ErrorAction)
    if ($InputObject.ProcessId -ne 41 -or $MethodName -ne 'GetOwnerSid') { throw 'Unexpected process' }
    if ($env:TEST_SID) { [pscustomobject]@{ Sid = $env:TEST_SID; ReturnValue = 0 } }
    else { throw 'Access denied' }
}
@(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json | ConvertTo-Json -Depth 6 -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-07 checks")
class MssqlD07PowerShellTests(unittest.TestCase):
    def test_engine_process_owner_is_checked_by_sid(self):
        default = {"Name": "MSSQLSERVER", "State": "Running", "ProcessId": 41}
        named = {**default, "Name": "MSSQL$AUDIT"}
        browser = {**default, "Name": "SQLBrowser"}
        for services, process, sid, verdict, counts in (
            ([browser], "sqlservr.exe", "S-1-5-18", "MANUAL", None),
            ([default, browser], "sqlservr.exe", "S-1-5-18", "VULNERABLE", (1, 1, 1, 0)),
            ([named], "sqlservr.exe", "S-1-5-20", "MANUAL", (1, 1, 0, 0)),
            ([named], "other.exe", "S-1-5-18", "MANUAL", (1, 0, 0, 1)),
            ([default], "sqlservr.exe", "", "MANUAL", (1, 0, 0, 1)),
            ([default, {**named, "ProcessId": 42}], "sqlservr.exe", "S-1-5-18",
             "VULNERABLE", (2, 1, 1, 1)),
        ):
            with self.subTest(services=services, process=process, sid=sid):
                env = dict(os.environ, TEST_SERVICES=json.dumps(services), TEST_PROCESS_NAME=process,
                           TEST_SID=sid, TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D07_check.ps1"))
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                record = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(record["final_result"], verdict)
                expected = ""
                if counts:
                    engines, checked, system, unknown = counts
                    expected = (
                        f"실행 엔진 {engines}개, 프로세스 계정 확인 {checked}개, "
                        f"LocalSystem {system}개, 추가 확인 {unknown}개"
                    )
                self.assertEqual(record["command_result"], expected)
