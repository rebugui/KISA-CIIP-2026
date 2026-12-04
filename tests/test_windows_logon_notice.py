import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "02.Windows서버/W57_check.ps1"
POWERSHELL = shutil.which("pwsh")
HARNESS = r"""
$env:POWERSHELL_RUNALL_MODE = '1'
function Get-ItemProperty {
    $notice = @{LegalNoticeCaption='Authorized access'; LegalNoticeText='Access is monitored'}
    switch ($env:CIIP_CASE) {
        blank { $notice.LegalNoticeCaption = " `t" }
        nul { $notice.LegalNoticeText = [string][char]0 }
        multiline { $notice.LegalNoticeText = [string[]]@('', 'Authorized access only') }
        missing { $notice.Remove('LegalNoticeText') }
        malformed { $notice.LegalNoticeText = 42 }
        denied { throw 'Access denied' }
    }
    [pscustomobject]$notice
}
& $env:CIIP_SCRIPT
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is required to exercise W-57")
class WindowsLogonNoticeTests(unittest.TestCase):
    def test_notice_requires_visible_caption_and_text(self):
        for case, verdict in (("blank", "VULNERABLE"), ("nul", "VULNERABLE"),
                              ("multiline", "GOOD"), ("missing", "VULNERABLE"),
                              ("malformed", "MANUAL"), ("denied", "MANUAL")):
            with self.subTest(case=case):
                run = subprocess.run(
                    [POWERSHELL, "-NoProfile", "-Command", HARNESS],
                    env=dict(os.environ, CIIP_CASE=case, CIIP_SCRIPT=str(SCRIPT)),
                    text=True, capture_output=True, check=True, timeout=30,
                )
                row = json.loads(run.stdout)
                self.assertEqual(row["item_id"], "W-57")
                self.assertEqual(row["final_result"], verdict)
