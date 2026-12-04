import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MySQLListenerScopeTests(unittest.TestCase):
    def test_listener_and_account_scope(self):
        cases = (
            ("0|127.0.0.1||0||1", "GOOD"),
            ("0|127.0.0.1|172.17.0.5|0||1", "MANUAL"),
            ("0|0.0.0.0|172.17.0.5|0||1", "VULNERABLE"),
            ("0|127.0.0.1||1|0.0.0.0|1", "VULNERABLE"),
            ("0|127.0.0.1||1||1", "MANUAL"),
            ("0|127.0.0.1,0:0:0:0:0:0:0:1|0:0::0000:0001|1|::0001|1", "GOOD"),
            ("0|::1|0000:0:0:0:0:0:0:0001|1|::1|1", "GOOD"),
            ("0|::|::1|1|::1|1", "VULNERABLE"),
            ("0|0:0:0:0:0:0:0::1|::1|1|::1|0", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            script = workspace / "08.DBMS/mysql/D10_check.sh"
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / script.relative_to(workspace), script)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            mock = workspace / "mysql"
            mock.write_text(
                '#!/bin/sh\n'
                'case " $* " in *" --protocol=TCP "*) ;; *) exit 2 ;; esac\n'
                'printf "%s\\n" "$CATALOG_RESULT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, expected in cases:
                with self.subTest(output=output):
                    env = {
                        **os.environ,
                        "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DB_HOST": "localhost",
                        "DB_PORT": "13306",
                        "DBMS_RUNALL_MODE": "1",
                        "CATALOG_RESULT": output,
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
