import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MssqlAdminGrantTests(unittest.TestCase):
    def test_catalog_result(self):
        valid = "CIIP:D04:COUNT:1:END\nCIIP:D04:GRANT:sa|ROLE:sysadmin:END"
        extra = valid.replace("COUNT:1", "COUNT:2") + "\nCIIP:D04:GRANT:EXTRA|SYSTEM:CONTROL SERVER:END"
        cases = (
            (valid, 0, True, "GOOD"),
            (extra, 0, True, "VULNERABLE"),
            (valid, 0, False, "MANUAL"),
            (valid, 1, True, "MANUAL"),
            (extra.replace("COUNT:2", "COUNT:3"), 0, True, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/MSSQL/D04_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "sqlcmd"
            mock.write_text(
                '#!/bin/sh\n'
                'case "$*" in *"CONTROL SERVER"*) ;; *) exit 9 ;; esac\n'
                'cat >/dev/null\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            approval = workspace / "approved"
            approval.write_text("sa|ROLE:sysadmin\n", encoding="utf-8")
            for output, exit_code, supplied, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_HOST": "localhost", "DBMS_PORT": "1521",
                        "DBMS_USER": "system", "DBMS_PASSWORD": "test-credential",
                        "DBMS_SID": "FREEPDB1", "DBMS_RUNALL_MODE": "1",
                        "CIIP_MSSQL_APPROVED_ADMIN_GRANTS": str(approval) if supplied else "",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DBMS_PASSWORD"], process.stdout)
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
