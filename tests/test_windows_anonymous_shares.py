import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W23_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-Service {
    [pscustomobject]@{Name='LanmanServer';Status='Running'}
    if ($env:CASE -eq 'ftp') { [pscustomobject]@{Name='FTPSVC';Status='Running'} }
}
function Get-SmbShare {
    if ($env:CASE -eq 'denied') { throw 'denied' }
    [pscustomobject]@{Name='data$';ShareType='FileSystemDirectory'}
}
function Get-Item {
    $key=[pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValue {
        param($name)
        if ($name -eq 'RestrictNullSessAccess') {
            if ($env:CASE -eq 'unrestricted') { return 0 }
            return 1
        }
        if ($env:CASE -eq 'exception') { return ,([string[]]@('data$')) }
    }
    $key
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class AnonymousShareTests(unittest.TestCase):
    def test_null_session_policy(self):
        for case, expected in (("restricted", "GOOD"), ("exception", "VULNERABLE"),
                               ("unrestricted", "MANUAL"), ("ftp", "MANUAL"), ("denied", "MANUAL")):
            with self.subTest(case=case):
                result = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                )
                row = json.loads(result.stdout)
                self.assertEqual(row["final_result"], expected)
                if case != "denied":
                    self.assertIn("data$", row["command_result"])
