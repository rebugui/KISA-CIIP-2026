import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W25_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-Service {
    if ($env:CIIP_CASE -eq 'absent') { return }
    [pscustomobject]@{ Status='Running' }
}
function Import-Module { if ($env:CIIP_CASE -eq 'no_module') { throw 'Module unavailable' } }
function Get-DnsServerZone {
    if ($env:CIIP_CASE -eq 'denied') { throw 'Access denied' }
    $mode = switch ($env:CIIP_CASE) {
        restricted { 'TransferToSecureServers' }
        disabled { 'NoTransfer' }
        unknown { 'Unexpected' }
        default { 'TransferAnyServer' }
    }
    [pscustomobject]@{ZoneName='example.test'; ZoneType='Primary'; IsDsIntegrated=$true; SecureSecondaries=$mode}
}
function Get-DnsServerZoneTransferPolicy {
    if ($env:CIIP_CASE -eq 'policy') { [pscustomobject]@{ Name='CustomPolicy' } }
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for W-25")
class WindowsDnsTransferTests(unittest.TestCase):
    def test_service_and_authoritative_zone_evidence(self):
        for case, expected in (("absent", "GOOD"), ("no_module", "MANUAL"), ("denied", "MANUAL"),
                               ("restricted", "GOOD"), ("disabled", "GOOD"), ("unknown", "MANUAL"),
                               ("any", "VULNERABLE"), ("policy", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run([POWERSHELL, "-NoProfile", "-Command", HARNESS],
                                     env=dict(os.environ, CIIP_CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                                     capture_output=True, text=True, check=True, timeout=30)
                row = json.loads(run.stdout)
                self.assertEqual(row["item_id"], "W-25")
                self.assertEqual(row["final_result"], expected)
