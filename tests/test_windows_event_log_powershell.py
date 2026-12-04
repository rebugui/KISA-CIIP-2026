import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버" / "W42_check.ps1"
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-WinEvent {
    param($ListLog, $ErrorAction)
    $size = 10MB
    $mode = 'AutoBackup'
    if ($ListLog -eq 'Security') {
        switch ($env:CIIP_W42_CASE) {
            'missing' { return }
            'undersized' { $size-- }
            'circular' { $mode = 'Circular' }
        }
    }
    [pscustomobject]@{ MaximumSizeInBytes = $size; LogMode = $mode }
}
& $env:CIIP_W42_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for Windows event log checks")
class WindowsEventLogTests(unittest.TestCase):
    def test_size_overwrite_and_missing_channel(self):
        for scenario, verdict, detail in (
            ("boundary", "MANUAL", "90일"),
            ("undersized", "VULNERABLE", "10,240KB 미만"),
            ("circular", "VULNERABLE", "덮어씀"),
            ("missing", "MANUAL", "Security: 설정 조회 불가"),
        ):
            with self.subTest(scenario=scenario):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_W42_CASE=scenario, CIIP_W42_SCRIPT=str(SCRIPT)),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                self.assertEqual(record["item_id"], "W-42")
                self.assertEqual(record["final_result"], verdict)
                self.assertIn(detail, record["inspection"]["summary"] + record["command_result"])
