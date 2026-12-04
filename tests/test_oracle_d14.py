import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleFilePermissionsTests(unittest.TestCase):
    def test_file_and_directory_write_access(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script_dir = root / "08.DBMS/Oracle"
            script_dir.mkdir(parents=True)
            script = script_dir / "D14_check.sh"
            shutil.copy2(ROOT / "08.DBMS/Oracle/D14_check.sh", script)
            shutil.copytree(ROOT / "lib", root / "lib")
            config = root / "network/admin"
            config.mkdir(parents=True)
            listener = config / "listener.ora"
            listener.touch()
            env = {**os.environ, "ORACLE_HOME": str(root), "TNS_ADMIN": str(config),
                   "DBMS_RUNALL_MODE": "1", "DBMS_PASSWORD": "", "ORACLE_PASSWORD": ""}
            for file_mode, dir_mode, expected in (
                (0o644, 0o755, "MANUAL"),
                (0o664, 0o755, "MANUAL"),
                (0o646, 0o755, "VULNERABLE"),
                (0o644, 0o777, "VULNERABLE"),
                (0o644, 0o756, "MANUAL"),
                (0o644, 0o757, "VULNERABLE"),
                (0o644, 0o1777, "MANUAL"),
            ):
                with self.subTest(file_mode=file_mode, dir_mode=dir_mode):
                    listener.chmod(file_mode)
                    config.chmod(dir_mode)
                    run = subprocess.run(["bash", str(script)], env=env, text=True,
                                         capture_output=True, check=True)
                    record = json.loads(run.stdout)
                    self.assertEqual(record["final_result"], expected)
                    if dir_mode == 0o777:
                        self.assertIn("공개 쓰기 1건", record["command_result"])
