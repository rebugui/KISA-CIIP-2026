import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PostgresqlSuperuserTests(unittest.TestCase):
    def test_superusers_are_compared_with_approved_policy(self):
        self.assert_policy("D04", "CIIP_POSTGRES_APPROVED_SUPERUSERS")

    def test_accounts_are_compared_with_approved_policy(self):
        self.assert_policy("D02", "CIIP_POSTGRES_APPROVED_ROLES")

    def test_ownership_is_compared_with_the_approved_policy(self):
        self.assert_policy("D20", "CIIP_POSTGRES_APPROVED_OBJECT_OWNERS")

    def assert_policy(self, item, policy_variable):
        script_path = Path("08.DBMS/postgresql") / f"{item}_check.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / script_path
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / script_path, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            for filename, content in {
                "pg_isready": 'case "$*" in *"-U ciip_auditor -d postgres") '
                              '[ "$PGPASSWORD" = "fixture-only-secret" ];; *) exit 1;; esac',
                "psql": 'if [ "$TEST_CHECK" = D20 ]; then\n'
                        '  case "$*" in\n'
                        '    *SELECT\\ 1*) exit 0;;\n'
                        '    *pg_catalog.pg_namespace*n.nspowner*d.datdba*) [ "$PGDATABASE" = audit=target ] || exit 3;;\n'
                        '    *) exit 2;;\n'
                        '  esac\n'
                        'fi\n'
                        'case "$*" in *pg_catalog.pg_roles*|*pg_catalog.pg_class*) '
                        'printf "%s\\n" "$TEST_ROLES"; exit "$TEST_QUERY_EXIT";; esac',
            }.items():
                fake = root / filename
                fake.write_text(f"#!/bin/sh\n{content}\n", encoding="utf-8")
                fake.chmod(0o755)
            policy = root / "approved.txt"
            for roles, approved, exit_status, expected in (
                ("1:postgres", None, "0", "MANUAL"),
                ("1:postgres", "postgres\n", "0", "GOOD"),
                ("1:postgres\n1:additional role", "postgres\n", "0", "VULNERABLE"),
                ("1:postgres", "postgres\n", "1", "MANUAL"),
                ("0:", "postgres\n", "0", "MANUAL"),
            ):
                with self.subTest(roles=roles, expected=expected):
                    if approved is not None:
                        policy.write_text(approved, encoding="utf-8")
                    env = {
                        **os.environ,
                        "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                        "DB_ADMIN_USER": "ciip_auditor",
                        "DB_ADMIN_PASS": "fixture-only-secret",
                        "DBMS_RUNALL_MODE": "1",
                        policy_variable: str(policy) if approved else "",
                        "TEST_ROLES": roles,
                        "TEST_QUERY_EXIT": exit_status,
                        "TEST_CHECK": item,
                        "CIIP_POSTGRES_DATABASE": "audit=target",
                    }
                    completed = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True,
                        timeout=10,
                    )
                    self.assertEqual(completed.returncode, 0, completed.stderr)
                    record = json.loads(completed.stdout[completed.stdout.index("{"):])
                    self.assertEqual(record["final_result"], expected)
                    if item == "D20" and expected == "VULNERABLE":
                        self.assertIn("객체 소유자 역할 2개, 승인 목록에 없는 역할 1개", record["command_result"])
                    self.assertNotIn("fixture-only-secret", completed.stdout)
