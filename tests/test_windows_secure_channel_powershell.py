import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버" / "W60_check.ps1"
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-ItemProperty {
    param($Path, $ErrorAction)
    if ($Path -ne 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters') {
        throw 'Unexpected policy path'
    }
    Write-Host 'Netlogon fixture queried'
    if ($env:CIIP_W60_CASE -eq 'unreadable') { throw 'Access denied' }
    $settings = @{ RequireSignOrSeal = 1; SealSecureChannel = 1; SignSecureChannel = 1 }
    switch ($env:CIIP_W60_CASE) {
        'disabled' { $settings.SignSecureChannel = 0 }
        'missing' { $settings.Remove('SignSecureChannel') }
    }
    [pscustomobject]$settings
}
& $env:CIIP_W60_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for Windows secure channel checks")
class WindowsSecureChannelTests(unittest.TestCase):
    def test_netlogon_policy_states(self):
        for scenario, verdict, evidence in (
            ("enabled", "GOOD", "SignSecureChannel: 1"),
            ("disabled", "VULNERABLE", "SignSecureChannel: 0"),
            ("missing", "MANUAL", "SignSecureChannel: 확인 불가"),
            ("unreadable", "MANUAL", "레지스트리를 조회할 수 없습니다"),
        ):
            with self.subTest(scenario=scenario):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_W60_CASE=scenario, CIIP_W60_SCRIPT=str(SCRIPT)),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                self.assertIn("Netlogon fixture queried", run.stdout)
                record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                self.assertEqual(record["item_id"], "W-60")
                self.assertEqual(record["final_result"], verdict)
                self.assertIn(evidence, record["command_result"])
