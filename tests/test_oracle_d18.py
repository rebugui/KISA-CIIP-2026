import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OraclePublicRoleTests(unittest.TestCase):
    def test_catalog_result(self):
        cases = (
            ("CIIP:D18:COUNT:0:0:END", 0, "GOOD"),
            ("CIIP:D18:COUNT:1:1:END", 0, "VULNERABLE"),
            ("CIIP:D18:COUNT:0:0:END", 1, "MANUAL"),
            ("CIIP:D18:COUNT:0:1:END", 0, "MANUAL"),
            ("ORA-00942: table or view does not exist", 0, "MANUAL"),
            ("CIIP:D18:COUNT:0:0:END\nCIIP:D18:COUNT:1:1:END", 0, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/Oracle/D18_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "sqlplus"
            mock.write_text(
                '#!/bin/sh\n[ "$*" = "-L -s /nolog" ] || exit 2\n'
                'cat >/dev/null\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, exit_code, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_HOST": "localhost", "DBMS_PORT": "1521",
                        "DBMS_USER": "system", "DBMS_PASSWORD": "test-credential",
                        "DBMS_SID": "FREEPDB1", "DBMS_RUNALL_MODE": "1",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DBMS_PASSWORD"], process.stdout)
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
