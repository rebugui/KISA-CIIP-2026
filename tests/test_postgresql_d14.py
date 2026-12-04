import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("08.DBMS/postgresql/D14_check.sh")


class PostgresqlConfigurationPermissionsTests(unittest.TestCase):
    def test_permissions_require_local_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            workspace = Path(tmp).resolve()
            root = workspace / "cluster"
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            conf_dir = root / "external"
            conf_dir.mkdir()
            config = conf_dir / "postgresql.conf"
            files = [config, root / "pg_hba.conf", root / "pg_ident.conf"]
            for file in files:
                file.touch(mode=0o600)
            included = conf_dir / "included.hba"
            included.touch(mode=0o640)
            rows = "\n".join([f"D:{root}", *(f"F:{file}" for file in files)])
            psql = root / "psql"
            psql.write_text(
                '#!/bin/sh\n'
                'case "$*" in\n'
                '  *pg_file_settings*) printf "%s\\n" "$TEST_ROWS";;\n'
                '  *server_version_num*) printf "%s\\n" "$TEST_VERSION";;\n'
                '  *pg_hba_file_rules*pg_ident_file_mappings*) printf "%s\\n" "$TEST_AUTH_ROWS";;\n'
                'esac\n'
            )
            psql.chmod(0o755)
            for local, mode, parent_mode, ancestor_mode, include_mode, version, verdict in (
                ("0", 0o666, 0o755, 0o755, 0o640, "180007", "MANUAL"),
                ("1", 0o640, 0o755, 0o755, 0o640, "180007", "MANUAL"),
                ("1", 0o666, 0o755, 0o755, 0o640, "180007", "VULNERABLE"),
                ("1", 0o640, 0o777, 0o755, 0o640, "180007", "VULNERABLE"),
                ("1", 0o640, 0o1777, 0o755, 0o640, "180007", "MANUAL"),
                ("1", 0o640, 0o755, 0o777, 0o640, "180007", "VULNERABLE"),
                ("1", 0o640, 0o755, 0o756, 0o640, "180007", "MANUAL"),
                ("1", 0o640, 0o755, 0o757, 0o640, "180007", "VULNERABLE"),
                ("1", 0o640, 0o755, 0o1777, 0o640, "180007", "MANUAL"),
                ("1", 0o640, 0o755, 0o755, 0o644, "160016", "VULNERABLE"),
                ("1", 0o640, 0o755, 0o755, 0o644, "150021", "MANUAL"),
            ):
                with self.subTest(local=local, mode=mode, parent_mode=parent_mode,
                                  ancestor_mode=ancestor_mode, version=version):
                    config.chmod(mode)
                    conf_dir.chmod(parent_mode)
                    workspace.chmod(ancestor_mode)
                    included.chmod(include_mode)
                    env = {
                        **os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                        "DB_ADMIN_PASS": "test-only", "DBMS_RUNALL_MODE": "1",
                        "CIIP_POSTGRES_LOCAL_FILESYSTEM": local, "TEST_ROWS": rows,
                        "TEST_VERSION": version,
                        "TEST_AUTH_ROWS": f"F:{files[1]}\nF:{included}",
                    }
                    output = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True,
                        timeout=10, check=True,
                    ).stdout
                    record = json.loads(output[output.index("{"):])
                    self.assertEqual(record["item_id"], "D-14")
                    self.assertEqual(record["final_result"], verdict)
                    if local == "1":
                        count = 4 if int(version) >= 160000 else 3
                        self.assertIn(f"설정 파일 {count}개", record["command_result"])
