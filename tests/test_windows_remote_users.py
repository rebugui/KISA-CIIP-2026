import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W14_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-LocalGroup { param($Name,$Sid,$ErrorAction) 'remote' }
function Get-LocalGroupMember {
 param($Group,$ErrorAction)
 if($env:MEMBER){[pscustomobject]@{Name=$env:MEMBER}}
}
function Get-CimInstance { [pscustomobject]@{PartOfDomain=$false} }
function secedit.exe {
 $path=$args[[array]::IndexOf($args,'/cfg')+1]
 Set-Content $path "SeRemoteInteractiveLogonRight = $env:RIGHTS"
 $global:LASTEXITCODE=0
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class RemoteUserTests(unittest.TestCase):
    def test_group_and_logon_rights(self):
        default = "*S-1-5-32-544,*S-1-5-32-555"
        for member, rights, review, expected in (
            ("", default, "", "VULNERABLE"), ("", default + ",*S-1-5-21-99", "", "MANUAL"),
            ("operator", default, "", "MANUAL"), ("AdministratorOps", default, "APPROVED", "GOOD"),
            ("operator", default, "UNNECESSARY", "VULNERABLE"),
        ):
            with self.subTest(member=member, rights=rights, review=review):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, MEMBER=member,
                    RIGHTS=rights, CIIP_WINDOWS_REMOTE_ACCESS_REVIEW=review, CIIP_SCRIPT=str(SCRIPT)),
                )
                self.assertEqual(json.loads(run.stdout)["final_result"], expected)
