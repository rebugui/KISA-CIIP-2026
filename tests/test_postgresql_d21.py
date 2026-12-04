import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PostgreSQLGrantOptionTests(unittest.TestCase):
    def test_catalog_result(self):
        cases = (
            ("CIIP:D21:0:END", 0, "GOOD"),
            ("CIIP:D21:2:END", 0, "VULNERABLE"),
            ("CIIP:D21:1:END", 0, "VULNERABLE"),
            ("CIIP:D21:invalid:END", 0, "MANUAL"),
            ("CIIP:D21:0:END", 1, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/postgresql/D21_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "psql"
            mock.write_text(
                '#!/bin/sh\n'
                'case "$*" in *CIIP:DB:*) printf "CIIP:DB:postgres\\nCIIP:DB:site with spaces\\n"; exit 0;; esac\n'
                'case "$*" in *n.nspacl*ty.typacl*d.datacl*) ;; *) exit 2;; esac\n'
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
