import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleListenerAccessTests(unittest.TestCase):
    def test_running_listener_endpoints(self):
        loopback = "  (DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=127.0.0.1)(PORT=1521)))"
        ipv6 = loopback.replace("127.0.0.1", "::1")
        external = loopback.replace("127.0.0.1", "0.0.0.0")
        ipc = "  (DESCRIPTION=(ADDRESS=(PROTOCOL=ipc)(KEY=EXTPROC1521)))"
        cases = (
            (f"{loopback}\n{ipv6}\n{ipc}", 0, "GOOD"),
            (ipc, 0, "GOOD"),
            (f"{loopback}\n{external}", 0, "MANUAL"),
            (f"{loopback}\nunparsed second endpoint", 0, "MANUAL"),
            (loopback, 1, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative_script = Path("08.DBMS/Oracle/D10_check.sh")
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
            for endpoints, exit_code, expected in cases:
                with self.subTest(endpoints=endpoints, exit_code=exit_code):
                    output = f"Listening Endpoints Summary...\n{endpoints}\nServices Summary...\n"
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
