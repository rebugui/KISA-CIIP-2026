import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버" / "W04_check.ps1"
POWERSHELL = shutil.which("pwsh")


@unittest.skipUnless(POWERSHELL, "PowerShell is required")
class LockoutThresholdTests(unittest.TestCase):
    def test_net_accounts_threshold(self):
        harness = """
$env:POWERSHELL_RUNALL_MODE = '1'
function net {
    if ($args[0] -ne 'accounts') { throw 'Unexpected command' }
    $global:LASTEXITCODE = [int]$env:TEST_NET_EXIT
    $env:TEST_NET_OUTPUT
}
& $env:TEST_SCRIPT
"""
        cases = (
            ("Lockout threshold: 5", 0, "GOOD"),
            ("잠금 임계값: 5", 0, "GOOD"),
            ("Lockout threshold: 6", 0, "VULNERABLE"),
            ("Lockout threshold: Never", 0, "VULNERABLE"),
            ("Unrecognized label: 5", 0, "MANUAL"),
            ("Lockout threshold: 5", 1, "MANUAL"),
            ("Lockout threshold: 5\nLockout threshold: 6", 0, "MANUAL"),
        )
        for output, exit_code, verdict in cases:
            with self.subTest(output=output, exit_code=exit_code):
                run = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", harness],
                    env=dict(os.environ, TEST_SCRIPT=str(SCRIPT), TEST_NET_OUTPUT=output,
                             TEST_NET_EXIT=str(exit_code)),
                    capture_output=True, text=True, timeout=30, check=True,
                )
                record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                self.assertEqual(record["item_id"], "W-04")
                self.assertEqual(record["final_result"], verdict)
