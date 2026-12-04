import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W27_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-ItemProperty {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -ne 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion') { throw 'unexpected key' }
    [pscustomobject]@{CurrentBuildNumber='20348'; UBR=169}
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required")
class WindowsBuildTests(unittest.TestCase):
    def test_servicing_revision_and_update_procedure(self):
        for latest, procedure, expected in (
            ("", "", "MANUAL"), ("20348.169", "ESTABLISHED", "GOOD"),
            ("20348.170", "", "VULNERABLE"), ("20348.169", "", "MANUAL"),
            ("", "ABSENT", "VULNERABLE"), ("17763.169", "ESTABLISHED", "MANUAL"),
            ("20348.168", "ESTABLISHED", "MANUAL"), ("bad", "ESTABLISHED", "MANUAL"),
        ):
            with self.subTest(latest=latest, procedure=procedure):
                run = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT),
                             CIIP_WINDOWS_LATEST_BUILD=latest, CIIP_WINDOWS_UPDATE_PROCEDURE=procedure),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                row = json.loads(run.stdout)
                self.assertEqual(row["item_id"], "W-27")
                self.assertEqual(row["final_result"], expected)
