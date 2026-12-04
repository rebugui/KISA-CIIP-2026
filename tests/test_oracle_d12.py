import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleListenerAuthenticationTests(unittest.TestCase):
    def test_running_listener_authentication(self):
        cases = (
            ("23.26", "ON: Local OS Authentication", 0, "N/A"),
            ("12.1", "ON: Local OS Authentication", 0, "N/A"),
            ("23.26", "OFF", 0, "VULNERABLE"),
            ("11.2", "ON: Password or Local OS Authentication", 0, "GOOD"),
            ("11.2", "ON: Local OS Authentication", 0, "VULNERABLE"),
            ("23.26", "ON: Local OS Authentication", 1, "MANUAL"),
            ("23.26", "OFF\nSecurity ON: Local OS Authentication", 0, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative_script = Path("08.DBMS/Oracle/D12_check.sh")
            script = workspace / relative_script
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / relative_script, script)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "lsnrctl"
            mock.write_text(
                '#!/bin/sh\n[ "$*" = "status LISTENER" ] || exit 2\n'
                'printf "%s\\n" "$LISTENER_STATUS"\nexit "$LISTENER_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for version, auth, exit_code, expected in cases:
                with self.subTest(version=version, auth=auth, exit_code=exit_code):
                    output = f"Version TNSLSNR for Linux: Version {version}.0 - Production\nSecurity {auth}\n"
                    env = {
                        **os.environ,
                        "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_RUNALL_MODE": "1",
                        "CIIP_ORACLE_LISTENER": "LISTENER",
                        "LISTENER_STATUS": output,
                        "LISTENER_EXIT": str(exit_code),
                    }
                    result = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)
