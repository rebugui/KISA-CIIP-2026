import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W15_check.ps1"
POWERSHELL = shutil.which("powershell")
HARNESS = r"""
$ErrorActionPreference='Stop'
$env:POWERSHELL_RUNALL_MODE='1'
$testKey='HKCU:\Software\'+[guid]::NewGuid().ToString('N')
New-Item $testKey | Out-Null
function Get-Item {param($LiteralPath,$ErrorAction)
 if($LiteralPath -ne 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography'){throw 'unexpected policy path'}
 if($case -eq 'denied'){throw 'denied'}
 Microsoft.PowerShell.Management\Get-Item -LiteralPath $testKey -ErrorAction Stop
}
try {
 $out=foreach($case in 'absent','0','1','2','3','text','denied'){
 if($case -notin 'absent','denied'){
 $v=if($case -eq 'text'){'2'}else{[int]$case}
 $type=if($case -eq 'text'){'String'}else{'DWord'}
 New-ItemProperty -LiteralPath $testKey -Name ForceKeyProtection -Value $v -PropertyType $type -Force | Out-Null
 }
 $r=((& $env:CIIP_SCRIPT) -join [Environment]::NewLine) | ConvertFrom-Json
 "$case $($r.final_result)"
 }
 $out
}finally{Remove-Item Function:Get-Item;Remove-Item -LiteralPath $testKey;Remove-Item Env:POWERSHELL_RUNALL_MODE}
"""


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Requires the Windows registry")
class KeyProtectionTests(unittest.TestCase):
    def test_key_protection_registry_values(self):
        run = subprocess.run(
            [POWERSHELL, "-NoProfile", "-Command", HARNESS], capture_output=True,
            text=True, check=True, timeout=60, env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT)),
        )
        self.assertEqual(run.stdout.splitlines(), [
            "absent VULNERABLE", "0 VULNERABLE", "1 VULNERABLE", "2 GOOD", "3 MANUAL",
            "text MANUAL", "denied MANUAL",
        ])
