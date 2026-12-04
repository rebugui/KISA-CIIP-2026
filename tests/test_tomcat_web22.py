import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Tomcat/WEB22_check.sh")


class TomcatErrorPageTests(unittest.TestCase):
    def test_default_tomcat_error_is_not_approved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            sample = root / "response.http"
            approved = root / "approved.html"
            approved.write_text("<h1>Page unavailable</h1>\n")
            for body, expected in (
                (approved.read_text(), "GOOD"),
                ("<address>Apache Tomcat/10.1.62</address>", "VULNERABLE"),
                ("<h1>Some other content</h1>", "MANUAL"),
            ):
                with self.subTest(expected=expected):
                    sample.write_bytes(f"HTTP/1.1 404 Not Found\r\n\r\n{body}".encode())
                    result = subprocess.run(
                        ["bash", str(script), "--required", "404", "--case", "404", str(approved), str(sample)],
                        env={**os.environ, "WS_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)
