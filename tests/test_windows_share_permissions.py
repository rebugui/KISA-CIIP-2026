import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W16_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-WmiObject {
    param($Class,$ErrorAction)
    if ($Class -eq 'Win32_Share') {
        [pscustomobject]@{Name='C$';Path='C:\';Type=2147483648}
        [pscustomobject]@{Name='자료$';Path='C:\data';Type=0}
        return
    }
    $entry=[pscustomobject]@{Name='자료$'}
    $entry | Add-Member ScriptMethod GetSecurityDescriptor {
        $ace=[pscustomobject]@{Trustee=[pscustomobject]@{SIDString='S-1-1-0'};AccessMask=1;AceType=0}
        if ($env:CASE -eq 'deny') { $ace.AceType=1 }
        if ($env:CASE -eq 'unreadable') { throw 'access denied' }
        [pscustomobject]@{ReturnValue=0;Descriptor=[pscustomobject]@{DACL=@($ace)}}
    }
    $entry
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class SharePermissionTests(unittest.TestCase):
    def test_hidden_data_share(self):
        for case, expected in (("allow", "VULNERABLE"), ("deny", "GOOD"), ("unreadable", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                )
                self.assertEqual(json.loads(run.stdout)["final_result"], expected)
