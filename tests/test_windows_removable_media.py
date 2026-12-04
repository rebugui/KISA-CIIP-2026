import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W53_check.ps1"
POWERSHELL = shutil.which("powershell")
HARNESS = r"""
$ErrorActionPreference='Stop'
$env:POWERSHELL_RUNALL_MODE='1'
$testKey='HKCU:\Software\'+[guid]::NewGuid().ToString('N')
New-Item $testKey | Out-Null
function Get-Item {param($LiteralPath,$ErrorAction)
 if($case -eq 'denied'){throw 'denied'}
 Microsoft.PowerShell.Management\Get-Item -LiteralPath $testKey -ErrorAction Stop
}
try {
 $out=foreach($case in 'absent','0','1','2','empty','dword','denied'){
 if($case -notin 'absent','denied'){
 $v=if($case -eq 'empty'){''}elseif($case -eq 'dword'){1}else{$case}
 $type=if($case -eq 'dword'){'DWord'}else{'String'}
 New-ItemProperty -LiteralPath $testKey -Name AllocateDASD -Value $v -PropertyType $type -Force | Out-Null
 }
 $r=((& $env:CIIP_SCRIPT) -join [Environment]::NewLine) | ConvertFrom-Json
 "$case $($r.final_result)"
 }
 $out
}finally{Remove-Item Function:Get-Item;Remove-Item -LiteralPath $testKey;Remove-Item Env:POWERSHELL_RUNALL_MODE}
"""


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Requires the Windows registry")
class RemovableMediaTests(unittest.TestCase):
    def test_removable_media_policy(self):
        run = subprocess.run(
            [POWERSHELL, "-NoProfile", "-Command", HARNESS], capture_output=True,
            text=True, check=True, timeout=60, env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT)),
        )
        self.assertEqual(run.stdout.splitlines(), [
            "absent GOOD", "0 GOOD", "1 VULNERABLE", "2 VULNERABLE", "empty MANUAL",
            "dword MANUAL", "denied MANUAL",
        ])


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required")
class PcMediaTests(unittest.TestCase):
    def test_policy_and_procedure(self):
        import json
        script = SCRIPT.parents[1] / "07.PC/P17_check.ps1"
        harness = """
function Get-ItemProperty {
    if ($env:MASK -eq 'denied') { throw 'access denied' }
    [pscustomobject]@{NoDriveTypeAutoRun=[int]$env:MASK}
}
& $env:CIIP_SCRIPT 6>$null
"""
        for mask, review, expected in (
            ("255", "", "MANUAL"), ("255", "IMPLEMENTED", "GOOD"),
            ("255", "ABSENT", "VULNERABLE"), ("221", "IMPLEMENTED", "MANUAL"),
            ("denied", "IMPLEMENTED", "MANUAL"),
        ):
            with self.subTest(mask=mask, review=review):
                proc = subprocess.run(
                    [shutil.which("pwsh"), "-NoProfile", "-Command", harness], check=True,
                    capture_output=True, text=True, timeout=30,
                    env=dict(os.environ, CIIP_SCRIPT=str(script), MASK=mask, POWERSHELL_RUNALL_MODE="1",
                             CIIP_PC_MEDIA_PROCEDURE_REVIEW=review),
                )
                self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
