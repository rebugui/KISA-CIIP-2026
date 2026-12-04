import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W58_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-CimInstance {
    param($ClassName,$Filter,$ErrorAction)
    if ($ClassName -eq 'Win32_UserProfile') {
        [pscustomobject]@{Special=$false;LocalPath='D:\Profiles\account'}
    }
}
function Get-Acl {
    param($LiteralPath,$ErrorAction)
    if ($env:CASE -eq 'denied') { throw 'access denied' }
    $acl = [pscustomobject]@{}
    $acl | Add-Member ScriptMethod GetAccessRules {
        $sid = if ($env:CASE -eq 'private') { 'S-1-5-18' } else { 'S-1-1-0' }
        [pscustomobject]@{IdentityReference=[pscustomobject]@{Value=$sid}; AccessControlType='Allow'}
    }
    $acl
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class HomePermissionTests(unittest.TestCase):
    def test_relocated_profile(self):
        for case, expected in (("private", "GOOD"), ("everyone", "VULNERABLE"), ("denied", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                )
                self.assertEqual(json.loads(run.stdout)["final_result"], expected)
