import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W35_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-OdbcDsn {
    param($DsnType,$Platform,$ErrorAction)
    if($DsnType -ne 'System'){throw 'unexpected scope'}
    if($Platform -eq '32-bit' -and $env:CASE -ne 'empty'){
        [pscustomobject]@{Name='fixture'}
    }
}
function Get-OdbcDriver {
    param($Platform,$ErrorAction)
    if($env:CASE -eq 'denied'){throw 'access denied'}
    [pscustomobject]@{Name='driver'}
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class OdbcTests(unittest.TestCase):
    def test_system_inventory_and_usage(self):
        for case, review, expected in (("empty", "", "GOOD"), ("dsn", "", "MANUAL"),
                                       ("dsn", "ALL_IN_USE", "GOOD"), ("dsn", "UNUSED_FOUND", "VULNERABLE"),
                                       ("denied", "ALL_IN_USE", "MANUAL")):
            with self.subTest(case=case, review=review):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, CASE=case,
                    CIIP_WINDOWS_SYSTEM_DSN_REVIEW=review, CIIP_SCRIPT=str(SCRIPT)),
                )
                self.assertEqual(json.loads(run.stdout)["final_result"], expected)
