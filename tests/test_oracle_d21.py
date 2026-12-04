import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleGrantOptionTests(unittest.TestCase):
    def test_catalog_result(self):
        valid = "CIIP:D21:COUNT:1:END\nCIIP:D21:ACCOUNT:SCHEMA_ADMIN:END"
        extra = valid.replace("COUNT:1", "COUNT:2") + "\nCIIP:D21:ACCOUNT:RETIRED:END"
        cases = (
            ("CIIP:D21:COUNT:0:END", 0, True, "GOOD"),
            (valid, 0, True, "GOOD"),
            (extra, 0, True, "VULNERABLE"),
            (valid, 0, False, "MANUAL"),
            (valid, 1, True, "MANUAL"),
            (extra.replace("COUNT:2", "COUNT:3"), 0, True, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/Oracle/D21_check.sh")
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
            approval = workspace / "approved"
            approval.write_text("SCHEMA_ADMIN\n", encoding="utf-8")
            for output, exit_code, supplied, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_HOST": "localhost", "DBMS_PORT": "1521",
                        "DBMS_USER": "system", "DBMS_PASSWORD": "test-credential",
                        "DBMS_SID": "FREEPDB1", "DBMS_RUNALL_MODE": "1",
                        "CIIP_ORACLE_APPROVED_GRANT_OPTION": str(approval) if supplied else "",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DBMS_PASSWORD"], process.stdout)
                    report = json.loads(process.stdout)
                    self.assertEqual(report["final_result"], expected)
                    if output == "CIIP:D21:COUNT:0:END":
                        self.assertIn("승인 목록에 없는 항목 0건", report["command_result"])
