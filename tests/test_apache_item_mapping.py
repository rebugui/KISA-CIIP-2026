import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
APACHE = Path("03.웹서버/Apache")


class ApacheItemMappingTests(unittest.TestCase):
    def test_ldap_scope_and_patch_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / APACHE
            directory.mkdir(parents=True)
            shutil.copytree(ROOT / "lib", root / "lib")
            command = root / "apache2ctl"
            command.write_text(
                '#!/bin/sh\n[ "$1" = -v ] || exit 2\nprintf "%s\\n" "$TEST_BANNER"\n'
                'exit "$TEST_EXIT"\n'
            )
            command.chmod(0o755)
            for item, output, status, verdict, evidence in (
                ("23", "", "0", "N/A", ""),
                ("25", "Server version: Apache/2.4.71 (Unix)", "0", "MANUAL", "2.4.71"),
                ("25", "Server version: Apache/2.4.71 (Unix)", "1", "MANUAL", ""),
                ("25", "Invalid test-only-sensitive-output", "0", "MANUAL", ""),
            ):
                with self.subTest(item=item, status=status, verdict=verdict):
                    script = directory / f"WEB{item}_check.sh"
                    shutil.copy2(ROOT / APACHE / script.name, script)
                    env = {
                        **os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                        "WS_RUNALL_MODE": "1", "TEST_BANNER": output, "TEST_EXIT": status,
                    }
                    result = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True,
                        text=True, timeout=10, check=True,
                    )
                    record = json.loads(result.stdout)
                    self.assertEqual(record["item_id"], f"WEB-{item}")
                    self.assertEqual(record["final_result"], verdict)
                    self.assertEqual(record["command_result"], evidence)
