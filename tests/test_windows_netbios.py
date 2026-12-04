import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W20_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-NetAdapter { return }
function Get-CimInstance {
    param($ClassName,$Filter,$ErrorAction)
    if($ClassName -ne 'Win32_NetworkAdapterConfiguration' -or $Filter -ne 'IPEnabled=True'){ throw 'unexpected query' }
    foreach($mode in ($env:MODES -split ',')){
        if($mode -eq 'none'){return}
        if($mode -eq 'denied'){throw 'denied'}
        $value=if($mode -ne 'missing'){[int]$mode}
        [pscustomobject]@{InterfaceIndex=12;TcpipNetbiosOptions=$value}
    }
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class NetbiosTests(unittest.TestCase):
    def test_all_ip_enabled_interfaces(self):
        for modes, expected in (("none", "MANUAL"), ("2", "GOOD"), ("1", "VULNERABLE"),
                                ("0,2", "MANUAL"), ("missing", "MANUAL"), ("0,1", "VULNERABLE"),
                                ("denied", "MANUAL")):
            with self.subTest(modes=modes):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30, env=dict(os.environ, MODES=modes, CIIP_SCRIPT=str(SCRIPT)),
                )
                self.assertEqual(json.loads(run.stdout)["final_result"], expected)
