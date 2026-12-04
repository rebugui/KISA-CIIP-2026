import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Nginx/WEB16_check.sh")


class NginxResponseHeaderTests(unittest.TestCase):
    def test_gateway_response_headers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            sample = root / "headers.http"
            for first, second, expected in (
                ("nginx", "nginx", "GOOD"),
                ("nginx", "nginx/1.30.8", "VULNERABLE"),
                ("nginx", None, "MANUAL"),
            ):
                with self.subTest(expected=expected):
                    headers = f"HTTP/1.1 200 OK\r\nServer: {first}\r\n\r\n"
                    if second:
                        headers += f"HTTP/1.1 404 Not Found\r\nServer: {second}\r\n\r\n"
                    sample.write_bytes(headers.encode())
                    result = subprocess.run(
                        ["bash", str(script), str(sample)],
                        env={**os.environ, "WS_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)
