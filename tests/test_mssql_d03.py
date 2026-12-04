import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MssqlPasswordPolicyTests(unittest.TestCase):
    def test_catalog_result(self):
        cases = (
            ("CIIP:D03:2:0:0:END", 0, "MANUAL"),
            ("CIIP:D03:2:1:1:END", 0, "VULNERABLE"),
            ("CIIP:D03:2:0:1:END", 0, "VULNERABLE"),
            ("", 0, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/MSSQL/D03_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "sqlcmd"
            mock.write_text(
                '#!/bin/sh\n'
                 'case " $* " in *" -P "*|*" -E "*) exit 2;; esac\n'
                '[ "$SQLCMDPASSWORD" = test-credential ] || exit 3\n'
                'cat >/dev/null\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, exit_code, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DB_HOST": "localhost", "DB_PORT": "1433",
                        "DB_USER": "audit", "DB_PASSWORD": "test-credential",
                        "DBMS_RUNALL_MODE": "1",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DB_PASSWORD"], process.stdout)
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
