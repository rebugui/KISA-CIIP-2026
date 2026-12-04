import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W09_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
function secedit {
    $output = $args[([array]::IndexOf($args, '/cfg') + 1)]
    Copy-Item -LiteralPath $env:CIIP_POLICY -Destination $output
    $global:LASTEXITCODE = 0
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required for Windows policy checks")
class WindowsPasswordPolicyTests(unittest.TestCase):
    def test_password_history_and_policy_section(self):
        with tempfile.TemporaryDirectory() as temporary:
            policy = Path(temporary) / "policy.inf"
            for history, verdict in (("4", "GOOD"), ("3", "VULNERABLE"), (None, "MANUAL")):
                with self.subTest(history=history):
                    rows = ["[System Access]", "MinimumPasswordLength = 8", "MinimumPasswordAge = 1",
                            "MaximumPasswordAge = 90", "PasswordComplexity = 1"]
                    if history is not None:
                        rows.append(f"PasswordHistorySize = {history}")
                    rows.extend(["[Other]", "PasswordHistorySize = 0"])
                    policy.write_text("\n".join(rows), encoding="utf-16")
                    run = subprocess.run(
                        [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                        env=dict(os.environ, TEMP=temporary, CIIP_POLICY=str(policy),
                                 CIIP_SCRIPT=str(SCRIPT), POWERSHELL_RUNALL_MODE="1"),
                        capture_output=True, text=True, check=True, timeout=30,
                    )
                    row = json.loads(run.stdout)
                    self.assertEqual(row["item_id"], "W-09")
                    self.assertEqual(row["final_result"], verdict)
                    self.assertEqual(list(Path(temporary).glob("ciip-w09-*.inf")), [])
