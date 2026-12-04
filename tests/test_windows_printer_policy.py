import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W55_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-ItemProperty {
    param($LiteralPath, $Name, $ErrorAction)
    if ($LiteralPath -ne 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers' -or
        $Name -ne 'AddPrinterDrivers') { throw 'Unexpected registry query' }
    $value = switch ($env:CIIP_CASE) {
        enabled { 1 }
        disabled { 0 }
        wrong_type { '1' }
        unreadable { throw 'Access denied' }
    }
    [pscustomobject]@{ AddPrinterDrivers = $value }
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required to exercise W-55")
class WindowsPrinterPolicyTests(unittest.TestCase):
    def test_shared_printer_driver_policy(self):
        for case, expected in (("enabled", "GOOD"), ("disabled", "VULNERABLE"),
                               ("wrong_type", "MANUAL"), ("unreadable", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                    text=True, capture_output=True, check=True, timeout=30,
                )
                result = json.loads(run.stdout)
                self.assertEqual(result["item_id"], "W-55")
                self.assertEqual(result["final_result"], expected)
