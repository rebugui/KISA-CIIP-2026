import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")
SCRIPT = ROOT / "03.웹서버/IIS/WEB12_check.ps1"


@unittest.skipUnless(POWERSHELL, "PowerShell is needed to exercise IIS WEB-12")
class IISLinkEvidenceTests(unittest.TestCase):
    def test_scans_nested_content_without_following_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            site = root / "site root"
            nested = site / "nested"
            nested.mkdir(parents=True)
            (nested / "local.lnk").touch()
            other = root / "other"
            other.mkdir()
            (other / "outside.url").touch()
            try:
                (site / "linked").symlink_to(other, target_is_directory=True)
            except OSError as error:
                self.skipTest(f"cannot create a symbolic link: {error}")
            env = {**os.environ, "WS_RUNALL_MODE": "1",
                   "CIIP_IIS_TEST_SCRIPT": str(SCRIPT), "CIIP_IIS_TEST_ROOT": str(site)}
            run = subprocess.run(
                [POWERSHELL, "-NoProfile", "-Command",
                 '& $env:CIIP_IIS_TEST_SCRIPT -PhysicalRoot @($env:CIIP_IIS_TEST_ROOT, '
                 '(Join-Path $env:CIIP_IIS_TEST_ROOT "missing")) 6>$null'],
                env=env, text=True, encoding="utf-8", capture_output=True, check=True, timeout=20,
            )
            row = json.loads(run.stdout)
            self.assertEqual(row["item_id"], "WEB-12")
            self.assertEqual(row["final_result"], "MANUAL")
            self.assertIn("바로가기 확장자 파일 1개, 재분석 지점 1개, 조회 실패 1개", row["command_result"])
