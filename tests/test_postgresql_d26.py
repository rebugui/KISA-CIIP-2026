import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PostgreSQLAuditSettingsTests(unittest.TestCase):
    def test_catalog_result(self):
        cases = (
            ("CIIP:D26:all:on:absent:database:END", 0, "MANUAL"),
            ("CIIP:D26:none:off:absent:database user:END", 0, "VULNERABLE"),
            ("CIIP:D26:all:on:absent:database:END", 1, "MANUAL"),
            ("CIIP:D26:all:on:unverified:configuration file:END", 0, "MANUAL"),
            ("CIIP:D26:all:on:none:configuration file:END", 0, "MANUAL"),
            ("CIIP:D26:all:on:configured:configuration file:END", 0, "MANUAL"),
            ("CIIP:D26:none:on:configured:command line:END", 0, "VULNERABLE"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/postgresql/D26_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "psql"
            mock.write_text(
                '#!/bin/sh\n'
                '[ "$PGDATABASE" = "$TEST_DATABASE" ] || exit 3\n'
                'for argument do [ "$argument" != "-d" ] || exit 4; query=$argument; done\n'
                'case "$query" in *pg_catalog.pg_settings*unverified*) ;; *) exit 2 ;; esac\n'
                'cat >/dev/null\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for index, (output, exit_code, expected) in enumerate(cases):
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DB_HOST": "localhost", "DB_PORT": "5432",
                        "DB_ADMIN_USER": "postgres", "DB_ADMIN_PASS": "test-credential",
                        "DBMS_RUNALL_MODE": "1", "CIIP_POSTGRESQL_REQUIRED_LOG_STATEMENT": "mod",
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    env.pop("CIIP_POSTGRESQL_AUDIT_DATABASE", None)
                    env["TEST_DATABASE"] = "postgres"
                    if index == 1:
                        env["CIIP_POSTGRESQL_AUDIT_DATABASE"] = "audit=target"
                        env["TEST_DATABASE"] = "audit=target"
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DB_ADMIN_PASS"], process.stdout)
                    report = json.loads(process.stdout)
                    self.assertEqual(report["final_result"], expected)
                    if expected == "VULNERABLE":
                        self.assertIn("PostgreSQL 기본 log_statement", report["inspection"]["summary"])
                    if exit_code:
                        self.assertEqual(report["command_result"], "")
                    else:
                        audit, source = output.split(":")[-3:-1]
                        self.assertIn(f"pgaudit.log={audit}", report["command_result"])
                        self.assertIn(f"log_statement 적용 출처={source}", report["command_result"])
