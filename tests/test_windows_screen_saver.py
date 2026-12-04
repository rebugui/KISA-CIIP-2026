import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W47_check.ps1"
PWSH = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function Get-ItemProperty {
 param($LiteralPath,$ErrorAction)
 if($LiteralPath -like '*Policies*'){
   if($env:CASE -eq 'denied'){ throw 'access denied' }
   if($env:CASE -eq 'off'){return [pscustomobject]@{ScreenSaveActive='0'}}
   if($env:CASE -eq 'long'){return [pscustomobject]@{ScreenSaveTimeOut='1000'}}
   return [pscustomobject]@{}
 }
 [pscustomobject]@{'SCRNSAVE.EXE'='scrnsave.scr';ScreenSaveActive='1';ScreenSaveTimeOut='600';ScreenSaverIsSecure='1'}
}
& $env:CIIP_SCRIPT 6>$null
"""


@unittest.skipUnless(PWSH, "PowerShell is required")
class ScreenSaverTests(unittest.TestCase):
    def check_effective_current_user_settings(self, script):
        for case, expected in (("valid", "GOOD"), ("off", "VULNERABLE"),
                               ("long", "VULNERABLE"), ("denied", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", HARNESS], capture_output=True,
                    text=True, check=True, timeout=30,
                    env=dict(os.environ, CASE=case, CIIP_SCRIPT=str(script)),
                )
                record = json.loads(run.stdout)
                self.assertEqual(record["final_result"], expected)
                self.assertTrue(record["command_result"])

    def test_server_effective_current_user_settings(self):
        self.check_effective_current_user_settings(SCRIPT)

    def test_pc_effective_current_user_settings(self):
        self.check_effective_current_user_settings(SCRIPT.parents[1] / "07.PC/P16_check.ps1")

    def test_pc_timeout_in_seconds(self):
        script = SCRIPT.parents[1] / "07.PC/P16_check.ps1"
        harness = """
$env:POWERSHELL_RUNALL_MODE='1'
function Get-ItemProperty {
    [pscustomobject]@{ ScreenSaveTimeOut=$env:SECONDS_CASE; ScreenSaverIsSecure='1'; ScreenSaveActive='1'; 'SCRNSAVE.EXE'='scrnsave.scr' }
}
& $env:CIIP_SCRIPT 6>$null
"""
        for seconds, expected in (("600", "GOOD"), ("601", "VULNERABLE"), ("0", "VULNERABLE")):
            with self.subTest(seconds=seconds):
                run = subprocess.run(
                    [PWSH, "-NoProfile", "-Command", harness], capture_output=True,
                    text=True, check=True, timeout=30,
                    env=dict(os.environ, SECONDS_CASE=seconds, CIIP_SCRIPT=str(script)),
                )
                record = json.loads(run.stdout)
                self.assertEqual(record["final_result"], expected)
                self.assertTrue(record["command_result"])
