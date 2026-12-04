import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W30_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-Service {
    if($env:CASE -ne 'absent'){[pscustomobject]@{Name='SNMP';Status='Running'}}
}
function Get-ItemProperty {
    $values=@{}; $values[$env:LABEL]=4; [pscustomobject]$values
}
function Get-Item {
    param($LiteralPath,$ErrorAction)
    if($LiteralPath -like '*Policies*'){throw [System.Management.Automation.ItemNotFoundException]::new()}
    if($env:CASE -eq 'denied'){throw "denied $env:LABEL"}
    $key=[pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValueNames { @($env:LABEL) }
    $key | Add-Member ScriptMethod GetValue { param($name) 4 }
    $key
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class SnmpCommunityTests(unittest.TestCase):
    def test_verdict_and_report_redaction(self):
        for case, label, expected in (("running", "ciip-private-check", "GOOD"),
                                      ("running", "public", "VULNERABLE"), ("running", "private", "VULNERABLE"),
                                      ("denied", "ciip-redaction", "MANUAL"), ("absent", "public", "GOOD")):
            with self.subTest(case=case, expected=expected):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, CASE=case, LABEL=label, CIIP_SCRIPT=str(SCRIPT)),
                )
                row = json.loads(run.stdout)
                if label.startswith("ciip-"):
                    self.assertNotIn(label, run.stdout + run.stderr)
                self.assertEqual(row["final_result"], expected)
