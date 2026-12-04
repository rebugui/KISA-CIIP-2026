import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WebApplicabilityTests(unittest.TestCase):
    def test_controls_for_other_products_return_not_applicable(self):
        with tempfile.TemporaryDirectory() as temporary:
            probe = Path(temporary) / "pgrep"
            probe.write_text("#!/bin/sh\nexit 0\n")
            probe.chmod(0o755)
            for platform, number, title in (
                ("Nginx", 13, "웹서비스설정파일노출제한"),
                ("Nginx", 15, "웹서비스의불필요한스크립트매핑제거"),
                ("Nginx", 23, "LDAP알고리즘적절하게구성"),
                ("Apache", 3, "비밀번호파일권한관리"),
                ("Apache", 15, "웹서비스의불필요한스크립트매핑제거"),
                ("Tomcat", 18, "웹서비스WebDAV비활성화"),
                ("Tomcat", 20, "SSL/TLS활성화"),
                ("Tomcat", 21, "HTTP리디렉션"),
            ):
                with self.subTest(platform=platform, number=number):
                    result = subprocess.run(
                        ["bash", str(ROOT / f"03.웹서버/{platform}/WEB{number:02}_check.sh")],
                        env={**os.environ, "PATH": f"{temporary}:{os.environ['PATH']}",
                             "WS_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    record = json.loads(result.stdout[result.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "N/A")
                    self.assertEqual(record["item_name"], title)

    @unittest.skipUnless(shutil.which("pwsh"), "PowerShell is needed for IIS checks")
    def test_iis_controls_for_other_products_return_not_applicable(self):
        for number, title in (
            (17, "웹서비스가상디렉토리삭제"),
            (23, "LDAP알고리즘적절하게구성"),
        ):
            with self.subTest(number=number):
                script = ROOT / f"03.웹서버/IIS/WEB{number:02}_check.ps1"
                result = subprocess.run(
                    ["pwsh", "-NoProfile", "-Command", "& $env:CIIP_TEST_SCRIPT 6>$null"],
                    env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_TEST_SCRIPT": str(script)},
                    capture_output=True, text=True, encoding="utf-8", check=True, timeout=20,
                )
                record = json.loads(result.stdout)
                self.assertEqual(record["item_id"], f"WEB-{number:02}")
                self.assertEqual(record["final_result"], "N/A")
                self.assertEqual(record["item_name"], title)
