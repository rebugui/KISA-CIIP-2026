import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleAuditPolicyTests(unittest.TestCase):
    def test_catalog_result(self):
        rule = "TEST_POLICY|CREATE TABLE|YES|YES"
        valid = f"CIIP:D26:MODE:1:END\nCIIP:D26:COUNT:1:END\nCIIP:D26:RULE:{rule}:END"
        cases = (
            (valid, 0, True, "GOOD"),
            (valid, 0, "\ufeff" + rule + "\r", "GOOD"),
            (valid, 0, "\ufeff\ufeff" + rule, "MANUAL"),
            (valid, 0, rule + "\n\ufeffSECOND_POLICY|DROP TABLE|YES|YES", "MANUAL"),
            (valid.replace("CREATE TABLE", "DROP TABLE"), 0, True, "VULNERABLE"),
            (valid, 0, False, "MANUAL"),
            (valid, 1, True, "MANUAL"),
            (valid.replace("COUNT:1", "COUNT:2"), 0, True, "MANUAL"),
            (valid, 0, rule.replace("|YES|YES", "|YES|NO"), "GOOD"),
            (valid.replace("|YES|YES", "|YES|NO"), 0, True, "VULNERABLE"),
            (valid.replace("|YES|YES", "|YES|NO").replace("COUNT:1", "COUNT:2")
             + f"\nCIIP:D26:RULE:{rule.replace('|YES|YES', '|NO|YES')}:END", 0, True, "GOOD"),
            (valid.replace("|YES|YES", "|YES|MAYBE"), 0, True, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/Oracle/D26_check.sh")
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
            for output, exit_code, supplied, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    required = rule if supplied is True else supplied or ""
                    approval.write_text(required + "\n", encoding="utf-8")
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_HOST": "localhost", "DBMS_PORT": "1521",
                        "DBMS_USER": "system", "DBMS_PASSWORD": "test-credential",
                        "DBMS_SID": "FREEPDB1", "DBMS_RUNALL_MODE": "1",
                        "CIIP_ORACLE_REQUIRED_AUDIT_RULES": str(approval) if supplied else "",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DBMS_PASSWORD"], process.stdout)
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
