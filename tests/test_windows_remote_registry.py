import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W44_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-Service {
    param($Name, $ErrorAction)
    if ('RemoteRegistry' -notlike $Name) { throw 'Unexpected service name' }
    if ($env:CIIP_STATE -eq 'absent') { return }
    if ($env:CIIP_STATE -eq 'denied') { throw 'Access denied' }
    [pscustomobject]@{Name='RemoteRegistry'; Status=$env:CIIP_STATE; StartType='Automatic'}
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for Windows service checks")
class WindowsRemoteRegistryTests(unittest.TestCase):
    def test_verdict_follows_current_service_state(self):
        for state, expected in (("Stopped", "GOOD"), ("Running", "VULNERABLE"),
                                ("StopPending", "MANUAL"), ("absent", "GOOD"), ("denied", "MANUAL")):
            with self.subTest(state=state):
                result = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT), CIIP_STATE=state),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                row = json.loads(result.stdout)
                self.assertEqual(row["item_id"], "W-44")
                self.assertEqual(row["final_result"], expected)
