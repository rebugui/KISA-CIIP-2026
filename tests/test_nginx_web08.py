import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Nginx/WEB08_check.sh")


class NginxTransferLimitTests(unittest.TestCase):
    def test_requires_both_transfer_directions(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            for args, download, expected in (
                (["DEFAULT"], "UNKNOWN", "MANUAL"),
                (["DEFAULT", "64k"], "LIMITED", "GOOD"),
                (["0001k"], "LIMITED", "GOOD"),
                (["0008m"], "LIMITED", "GOOD"),
                (["8m", "0"], "LIMITED", "VULNERABLE"),
                (["0000k"], "LIMITED", "VULNERABLE"),
                (["1m"], "UNLIMITED", "VULNERABLE"),
                (["invalid"], "LIMITED", "MANUAL"),
                (["0001T"], "LIMITED", "MANUAL"),
            ):
                with self.subTest(args=args, download=download, expected=expected):
                    result = subprocess.run(
                        ["bash", str(script), *args],
                        env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_NGINX_DOWNLOAD_LIMIT": download},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)
