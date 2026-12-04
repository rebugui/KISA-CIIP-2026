import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Apache/WEB24_check.sh")


class ApacheUploadPathTests(unittest.TestCase):
    def test_checks_serving_root_and_permissions(self):
        for platform in ("Apache", "Nginx", "Tomcat", "JEUS", "WebtoB"):
            self.assert_paths(platform)

    def assert_paths(self, platform):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            relative = Path("03.웹서버") / platform / SCRIPT.name
            script = root / relative
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / relative, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            document_root = root / "www"
            document_root.mkdir()
            for folder, mode, verdict in (
                (document_root / "uploads", 0o750, "VULNERABLE"),
                (root / "separate", 0o755, "VULNERABLE"),
                (root / "restricted", 0o750, "MANUAL"),
            ):
                with self.subTest(mode=mode, folder=folder.name):
                    folder.mkdir()
                    folder.chmod(mode)
                    output = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, "WS_RUNALL_MODE": "1",
                             f"CIIP_{platform.upper()}_UPLOAD_DIR": str(folder),
                             f"CIIP_{platform.upper()}_DOCUMENT_ROOT": str(document_root)},
                        capture_output=True, check=True, text=True, timeout=10,
                    ).stdout
                    row = json.loads(output)
                    self.assertEqual(row["item_id"], "WEB-24")
                    self.assertEqual(row["final_result"], verdict)
