import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Apache/WEB19_check.sh")


class ApacheSsiTests(unittest.TestCase):
    def test_module_query_uses_ssi_evidence(self):
        for output, exit_code, expected in (
            ("Loaded Modules:\n core_module (static)\n dav_module (shared)", "0", "GOOD"),
            ("Loaded Modules:\n core_module (static)\n include_module (shared)", "0", "MANUAL"),
            ("Loaded Modules:\n core_module (static)\n proxy_module (shared)", "0", "MANUAL"),
            ("Loaded Modules:\n core_module (static)", "1", "MANUAL"),
            ("Unexpected command output", "0", "MANUAL"),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                script = root / SCRIPT
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / SCRIPT, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                command = root / "apache2ctl"
                command.write_text(
                    '#!/bin/sh\n[ "$1" = -M ] || exit 2\nprintf "%s\\n" "$TEST_MODULES"\n'
                    'exit "$TEST_EXIT"\n'
                )
                command.chmod(0o755)
                result = subprocess.run(
                    ["bash", str(script)],
                    env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                         "WS_RUNALL_MODE": "1", "TEST_MODULES": output, "TEST_EXIT": exit_code},
                    text=True, capture_output=True, timeout=10, check=True,
                )
                record = json.loads(result.stdout)
                self.assertEqual(record["item_id"], "WEB-19")
                self.assertEqual(record["final_result"], expected)
