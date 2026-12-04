import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W62_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-CimInstance {
    if ($env:ENTRY -eq 'denied') { throw 'denied' }
    [pscustomobject]@{Name=$env:ENTRY; Location='Run'}
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class StartupReviewTests(unittest.TestCase):
    def test_periodic_review_and_necessity(self):
        for name, periodic, unnecessary, expected in (
            ("SecurityHealth", "", "", "MANUAL"), ("Windows helper", "", "", "MANUAL"),
            ("utility.lnk", "YES", "NO", "GOOD"), ("Windows helper", "NO", "YES", "VULNERABLE"),
            ("utility", "YES", "YES", "MANUAL"), ("denied", "YES", "NO", "MANUAL"),
        ):
            with self.subTest(name=name, periodic=periodic, unnecessary=unnecessary):
                result = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, ENTRY=name, CIIP_SCRIPT=str(SCRIPT),
                             CIIP_WINDOWS_STARTUP_PERIODIC_REVIEW=periodic,
                             CIIP_WINDOWS_UNNECESSARY_STARTUP=unnecessary),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                self.assertEqual(json.loads(result.stdout)["final_result"], expected)
