import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W61_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-CimInstance {
    param($ClassName,$Filter,$ErrorAction)
    if ($ClassName -eq 'Win32_MountPoint') {
        if ($env:CASE -eq 'mounted') { [pscustomobject]@{Volume=[pscustomobject]@{DeviceID='extra'}} }
        return
    }
    if ($ClassName -ne 'Win32_Volume' -or $Filter -ne 'DriveType=3') { throw 'unexpected query' }
    if ($env:CASE -eq 'empty') { return }
    [pscustomobject]@{DeviceID='system'; DriveLetter='C:'; Name='C:'; FileSystem='NTFS'}
    $drive = if ($env:CASE -eq 'letter') { 'R:' }
    if ($env:CASE -eq 'unknown') {
        [pscustomobject]@{DriveLetter='T:'; Name='T:'; FileSystem=$null}
    }
    [pscustomobject]@{DeviceID='extra'; DriveLetter=$drive; Name='extra'; FileSystem='FAT32'}
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required")
class WindowsFileSystemTests(unittest.TestCase):
    def test_fixed_volume_coverage(self):
        for case, expected in (("letter", "VULNERABLE"), ("mounted", "VULNERABLE"),
                               ("unmounted", "GOOD"), ("unknown", "MANUAL"), ("empty", "MANUAL")):
            with self.subTest(case=case):
                result = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_SCRIPT=str(SCRIPT), CASE=case),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                row = json.loads(result.stdout)
                self.assertEqual(row["item_id"], "W-61")
                self.assertEqual(row["final_result"], expected)
