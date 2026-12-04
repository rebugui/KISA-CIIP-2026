import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버" / "W22_check.ps1"
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Import-Module { param($Name, $ErrorAction) }
function Get-Website {
    param($ErrorAction)
    if ($env:CIIP_W22_CASE -ne 'no-ftp') {
        foreach ($root in @('D:\custom-ftp', 'E:\second-ftp')) {
            [pscustomobject]@{ PhysicalPath = $root; Bindings = @{ Collection = @(@{ Protocol = 'ftp' }) } }
        }
    }
    [pscustomobject]@{ PhysicalPath = 'C:\http'; Bindings = @{ Collection = @(@{ Protocol = 'http' }) } }
}
function Get-Acl {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -eq 'E:\second-ftp' -and $env:CIIP_W22_CASE -eq 'unreadable') {
        throw 'Access denied'
    }
    $acl = [pscustomobject]@{ Root = $LiteralPath }
    $acl | Add-Member ScriptMethod GetAccessRules {
        param($Explicit, $Inherited, $IdentityType)
        if (-not ($Explicit -and $Inherited) -or
            $IdentityType -ne [System.Security.Principal.SecurityIdentifier]) {
            throw 'Expected explicit and inherited rules by SID'
        }
        if ($this.Root -eq 'E:\second-ftp' -and $env:CIIP_W22_CASE -eq 'everyone') {
            [pscustomobject]@{ IdentityReference = @{ Value = 'S-1-1-0' }; AccessControlType = 'Allow'; FileSystemRights = 'Read' }
        }
    }
    $acl
}
& $env:CIIP_W22_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for IIS FTP ACL checks")
class WindowsFtpAclTests(unittest.TestCase):
    def test_configured_ftp_roots(self):
        for scenario, verdict, evidence in (
            ("clear", "GOOD", "FTP 사이트 2개, ACL 확인 2개"),
            ("everyone", "VULNERABLE", "Everyone 허용 1개"),
            ("unreadable", "MANUAL", "ACL 확인 1개, 확인 불가 1개"),
            ("no-ftp", "MANUAL", "FTP 사이트 0개, ACL 확인 0개"),
        ):
            with self.subTest(scenario=scenario):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_W22_CASE=scenario, CIIP_W22_SCRIPT=str(SCRIPT)),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                record = json.loads(run.stdout)
                self.assertEqual(record["item_id"], "W-22")
                self.assertEqual(record["final_result"], verdict)
                self.assertIn(evidence, record["command_result"])
