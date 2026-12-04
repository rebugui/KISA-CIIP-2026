import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DbmsServiceAccountTests(unittest.TestCase):
    def test_exact_daemon_names_and_effective_user_ids(self):
        cases = (
            ("1000 S cub_master\n1001 S /opt/cubrid/bin/cub_broker\n", 0, "MANUAL"),
            ("1000 S cub_master\n1001 S /opt/cubrid/bin/cub_broker\n1000 S cub_server\n", 0, "GOOD"),
            ("1000 S cub_master\n0 S cub_manager\n", 0, "VULNERABLE"),
            ("1001 S cub_broker\n1000 Z cub_server\n", 0, "MANUAL"),
            ("1000 S cub_server\n0 Zs cub_broker\n", 0, "GOOD"),
            ("0 Z cub_server\n", 0, "MANUAL"),
            ("0 S unrelated_cub_broker\n", 0, "MANUAL"),
            ("unknown S cub_master\n", 0, "MANUAL"),
            ("1000 S cub_master\n", 1, "MANUAL"),
        )
        for processes, ps_exit, expected in cases:
            self.assert_diagnosis("CUBRID", processes, ps_exit, expected)

    def test_altibase_exact_daemon_name(self):
        for processes, expected in (
            ("1000 S /opt/altibase/bin/altibase\n", "GOOD"),
            ("0 S altibase\n", "VULNERABLE"),
            ("0 S altibase_backup\n", "MANUAL"),
        ):
            self.assert_diagnosis("Altibase", processes, 0, expected)

    def test_mysql_exact_daemon_names(self):
        for processes, expected in (
            ("999 S /usr/sbin/mysqld\n", "GOOD"),
            ("999 S mysqld\n0 S mariadbd\n", "VULNERABLE"),
            ("0 S mysqld_safe\n", "MANUAL"),
        ):
            self.assert_diagnosis("mysql", processes, 0, expected)

    def test_oracle_requires_instance_process(self):
        for processes, expected in (
            ("54321 S ora_pmon_FREE\n54321 S tnslsnr\n", "GOOD"),
            ("54321 S tnslsnr\n", "MANUAL"),
            ("54321 S ora_pmon_FREE\n0 S tnslsnr\n", "VULNERABLE"),
        ):
            self.assert_diagnosis("Oracle", processes, 0, expected)

    def test_postgresql_uses_daemon_effective_uid(self):
        for processes, expected in (
            ("999 S postgres\n0 S postgres-backup\n", "GOOD"),
            ("0 S /usr/lib/postgresql/bin/postgres\n", "VULNERABLE"),
            ("0 S postgres-backup\n", "MANUAL"),
        ):
            self.assert_diagnosis("postgresql", processes, 0, expected)

    def test_mssql_uses_daemon_effective_uid(self):
        for processes, expected in (
            ("10001 S sqlservr\n0 S sqlservr-wrapper\n", "GOOD"),
            ("10001 S sqlservr\n0 S /opt/mssql/bin/sqlservr\n", "VULNERABLE"),
            ("0 S sqlservr-wrapper\n", "MANUAL"),
        ):
            self.assert_diagnosis("MSSQL", processes, 0, expected)

    def assert_diagnosis(self, platform, processes, ps_exit, expected):
        script_path = Path("08.DBMS") / platform / "D07_check.sh"
        with self.subTest(processes=processes, ps_exit=ps_exit):
            with tempfile.TemporaryDirectory() as temporary:
                workspace = Path(temporary)
                script = workspace / script_path
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / script_path, script)
                shutil.copytree(ROOT / "lib", workspace / "lib")
                fake_bin = workspace / "bin"
                fake_bin.mkdir()
                ps = fake_bin / "ps"
                ps.write_text(
                    '#!/bin/sh\n'
                    'case "$*" in\n'
                    '  *stat=*) printf "%s" "$TEST_PS_OUTPUT" ;;\n'
                    '  *) printf "%s" "$TEST_PS_OUTPUT" | awk \'{print $1, $3}\' ;;\n'
                    'esac\nexit "$TEST_PS_EXIT"\n',
                    encoding="utf-8",
                )
                ps.chmod(0o755)
                env = {
                    **os.environ,
                    "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}",
                    "TEST_PS_OUTPUT": processes,
                    "TEST_PS_EXIT": str(ps_exit),
                    "DBMS_RUNALL_MODE": "1",
                    "ORACLE_SID": "FREE",
                }
                process = subprocess.run(
                    ["bash", str(script)], env=env, capture_output=True,
                    text=True, check=True, timeout=10,
                )
                result = json.loads(process.stdout)
                self.assertEqual(result["item_id"], "D-07")
                self.assertEqual(result["final_result"], expected)
