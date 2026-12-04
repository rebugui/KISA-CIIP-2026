import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W41_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE='1'
function w32tm {
    $global:LASTEXITCODE = [int]$env:QUERY_EXIT
    $env:CONFIG -split '\n'
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required")
class WindowsTimeTests(unittest.TestCase):
    def test_client_settings(self):
        provider = "NtpServer (Local)\nEnabled: 1 (Local)"
        for mode, enabled, peer, code, expected in (
            ("NoSync", "1", "", 0, "VULNERABLE"),
            ("NTP", "1", "clock.example.test,0x8", 0, "GOOD"),
            ("NTP", "0", "clock.example.test", 0, "MANUAL"),
            ("NTP", "1", "", 0, "MANUAL"),
            ("NT5DS", "1", "", 0, "MANUAL"),
            ("NTP", "1", "clock.example.test", 1, "MANUAL"),
        ):
            with self.subTest(mode=mode, enabled=enabled, peer=peer, code=code):
                config = (f"NtpClient (Policy)\nEnabled: {enabled} (Policy)\nType: {mode} (Policy)\n"
                          f"NtpServer: {peer} (Policy)\n\n{provider}")
                result = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CONFIG=config, QUERY_EXIT=str(code), CIIP_SCRIPT=str(SCRIPT)),
                    capture_output=True, text=True, check=True, timeout=30,
                )
                row = json.loads(result.stdout)
                self.assertEqual(row["item_id"], "W-41")
                self.assertEqual(row["final_result"], expected)
