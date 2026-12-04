import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PostgreSQLAuditTableTests(unittest.TestCase):
    def test_catalog_result(self):
        cases = (
            ("CIIP:D17:RESTRICTED:END", 0, "GOOD"),
            ("CIIP:D17:EXCESS:END", 0, "VULNERABLE"),
            ("CIIP:D17:UNKNOWN:END", 0, "MANUAL"),
            ("CIIP:D17:RESTRICTED:END", 1, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/postgresql/D17_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "psql"
            mock.write_text(
                '#!/bin/sh\n'
                '[ "$#" -gt 0 ] || exit 2\n'
                'for argument do query=$argument; done\n'
                'case "$query" in *">= 170000"*"MAINTAIN"*) ;; *) exit 2 ;; esac\n'
                'cat >/dev/null\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, exit_code, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DB_HOST": "localhost", "DB_PORT": "5432",
                        "DB_ADMIN_USER": "postgres", "DB_ADMIN_PASS": "test-credential",
                        "DBMS_RUNALL_MODE": "1",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    env["CIIP_POSTGRESQL_AUDIT_TABLES"] = "public.audit_events,public.audit_archive"
                    for arguments in ([], ["public.audit_events"]):
                        process = subprocess.run(
                            ["bash", str(script), *arguments],
                            env=env, capture_output=True, text=True, check=True,
                        )
                        self.assertNotIn(env["DB_ADMIN_PASS"], process.stdout)
                        self.assertEqual(json.loads(process.stdout)["final_result"], expected)
