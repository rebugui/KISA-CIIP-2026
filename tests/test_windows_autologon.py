import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W52_check.ps1"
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
 New-ItemProperty -LiteralPath $testKey -Name AutoAdminLogon -Value $v -PropertyType $type -Force | Out-Null
 }
 $r=((& $env:CIIP_SCRIPT) -join [Environment]::NewLine) | ConvertFrom-Json
 "$case $($r.final_result)"
 }
 $out
}finally{Remove-Item Function:Get-Item;Remove-Item -LiteralPath $testKey;Remove-Item Env:POWERSHELL_RUNALL_MODE}
"""


@unittest.skipUnless(os.name == "nt" and POWERSHELL, "Requires the Windows registry")
class AutoLogonTests(unittest.TestCase):
    def test_autologon_registry_values(self):
        run = subprocess.run(
            [POWERSHELL, "-NoProfile", "-Command", HARNESS], capture_output=True,
            text=True, check=True, timeout=60, env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT)),
        )
        self.assertEqual(run.stdout.splitlines(), [
            "absent GOOD", "0 GOOD", "1 VULNERABLE", "2 MANUAL", "empty MANUAL",
            "dword MANUAL", "denied MANUAL",
        ])


@unittest.skipUnless(shutil.which("pwsh"), "PowerShell is required")
class PcAutoLogonTests(unittest.TestCase):
    def test_registry_evidence_and_read_failure(self):
        script = SCRIPT.parents[1] / "07.PC/P12_check.ps1"
        harness = r"""
$env:PC_RUNALL_MODE = '1'
function Get-Item {
    if ($case -eq 'denied') { throw 'access denied' }
    $key = [pscustomobject]@{}
    $key | Add-Member ScriptMethod GetValue {
        param($name, $default, $options)
        if ($name -ne 'AutoAdminLogon') { throw 'unexpected registry value' }
        switch ($case) {
            'absent' { return $null }
            'dword' { return [int]1 }
            default { return $case }
        }
    }
    return $key
}
foreach ($case in 'absent','0','1','2','dword','denied') {
    $record = (& $env:CIIP_SCRIPT 6>$null) | ConvertFrom-Json
    "$case $($record.item_id) $($record.final_result)"
}
"""
        run = subprocess.run(
            [shutil.which("pwsh"), "-NoProfile", "-Command", harness], check=True,
            capture_output=True, text=True, timeout=30, env=dict(os.environ, CIIP_SCRIPT=str(script)),
        )
        self.assertEqual(run.stdout.splitlines(), [
            "absent PC-12 GOOD", "0 PC-12 GOOD", "1 PC-12 VULNERABLE",
            "2 PC-12 MANUAL", "dword PC-12 MANUAL", "denied PC-12 MANUAL",
        ])
