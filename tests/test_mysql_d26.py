import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MySQLAuditDestinationTests(unittest.TestCase):
    def test_report_records_the_active_output_destination(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/mysql/D26_check.sh")
            script = workspace / relative
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / relative, script)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            client = workspace / "mysql"
            client.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            client.chmod(0o755)

            for destination, active, sql_log_off, audit, exit_code, verdict in (
                ("FILE", 1, 0, 0, 0, "GOOD"),
                ("TABLE", 1, 0, 0, 0, "GOOD"),
                ("FILE,TABLE", 1, 0, 0, 0, "GOOD"),
                ("NONE", 0, 0, 0, 0, "MANUAL"),
                ("TABLE", 1, 1, 0, 0, "MANUAL"),
                ("TABLE", 1, 1, 1, 0, "GOOD"),
                ("FILE", 1, 0, 0, 1, "MANUAL"),
            ):
                with self.subTest(destination=destination, sql_log_off=sql_log_off, audit=audit, exit_code=exit_code):
                    env = {
                        **os.environ,
                        "PATH": f"{workspace}{os.pathsep}{os.environ['PATH']}",
                        "DBMS_RUNALL_MODE": "1",
                        "CIIP_MYSQL_AUDIT_POLICY_REVIEW": "MATCH",
                        "CATALOG_RESULT": f"{active}\t0\t{audit}\t{destination}\t{sql_log_off}",
                        "CATALOG_EXIT": str(exit_code),
                    }
                    run = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True,
                        check=True, timeout=10,
                    )
                    report = json.loads(run.stdout)
                    self.assertEqual(report["final_result"], verdict)
                    if exit_code:
                        self.assertEqual(report["command_result"], "")
                    else:
                        self.assertIn(f"로그 출력 대상 {destination}", report["command_result"])
                        self.assertIn(f"전역 sql_log_off {sql_log_off}", report["command_result"])
