import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
POSTGRESQL = Path("08.DBMS/postgresql")


class PostgresqlApplicabilityTests(unittest.TestCase):
    def test_target_specific_controls_do_not_query_postgresql(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp)
            scripts = workspace / POSTGRESQL
            scripts.mkdir(parents=True)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            (workspace / "psql").write_text('#!/bin/sh\ntouch "$TEST_SQL_CALLED"\nexit 1\n')
            (workspace / "psql").chmod(0o755)
            (workspace / "uname").write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_KERNEL"\n')
            (workspace / "uname").chmod(0o755)
            for item, kernel, verdict in (
                ("12", "Linux", "N/A"),
                ("13", "Linux", "N/A"), ("13", "MINGW64_NT-10.0", "MANUAL"),
                ("15", "Linux", "N/A"), ("16", "Linux", "N/A"), ("19", "Linux", "N/A"),
                ("22", "Linux", "N/A"), ("23", "Linux", "N/A"), ("24", "Linux", "N/A"),
            ):
                with self.subTest(item=item, kernel=kernel):
                    script = scripts / f"D{item}_check.sh"
                    shutil.copy2(ROOT / POSTGRESQL / script.name, script)
                    env = {
                        **os.environ, "PATH": f"{workspace}{os.pathsep}{os.environ['PATH']}",
                        "DBMS_RUNALL_MODE": "1", "TEST_KERNEL": kernel,
                        "TEST_SQL_CALLED": str(workspace / "called"),
                    }
                    proc = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    result = json.loads(proc.stdout)
                    self.assertEqual(result["item_id"], f"D-{item}")
                    self.assertEqual(result["final_result"], verdict)
                    self.assertFalse((workspace / "called").exists())
