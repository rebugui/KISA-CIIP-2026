import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/WebtoB/WEB06_check.sh")


class WebtobUpperDirectoryTests(unittest.TestCase):
    def test_webtob_five_node_settings(self):
        for content, verdict in (
            ('*NODE node1\nSHMKEY=0x4000, UpperDirRestrict = Y\n', "GOOD"),
            ('*NODE node1\nUpperDirRestrict=N\n', "MANUAL"),
            ('*NODE node1\n# UpperDirRestrict=Y\n', "MANUAL"),
            ('*NODE node1\nUpperDirRestrict=Y\nnode2\nUpperDirRestrict=N\n', "MANUAL"),
            ('*NODE node1\nUpperDirRestrict=Y, UpperDirRestrict=N\n', "MANUAL"),
            ('*NODE node1\nUpperDirRestrict=Y\nnode2\nUpperDirRestrict="Y"\n', "GOOD"),
            ('*NODE node1\nUpperDirRestrict=Y\nnode1\nUpperDirRestrict=Y\n', "MANUAL"),
            ('*NODE node1\nUpperDirRestrict=Y\n*NODE node1\nUpperDirRestrict=Y\n', "MANUAL"),
            ('{"server":{}}', "MANUAL"),
            ('node:\n  note: |\n    *NODE app\n    UpperDirRestrict=Y\n', "MANUAL"),
        ):
            with self.subTest(content=content), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                script = root / SCRIPT
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / SCRIPT, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                config = root / "http.m"
                config.write_text(content)
                output = subprocess.run(
                    ["bash", str(script), str(config)],
                    env={**os.environ, "WS_RUNALL_MODE": "1"}, capture_output=True,
                    check=True, text=True, timeout=10,
                ).stdout
                result = json.loads(output)
                self.assertEqual(result["item_id"], "WEB-06")
                self.assertEqual(result["final_result"], verdict)
