import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class MssqlSystemObjectGrantTests(unittest.TestCase):
    def test_only_successful_consistent_catalog_results_become_evidence(self):
        cases = (
            ("CIIP:D11:0:0:END", 0, "직접 부여 0건, public·guest 대상 0건"),
            ("CIIP:D11:2412:42:END", 0, "직접 부여 2412건, public·guest 대상 42건"),
            ("CIIP:D11:1:2:END", 0, ""),
            ("CIIP:D11:1:0:END", 1, ""),
            ("", 0, ""),
        )
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            relative = Path("08.DBMS/MSSQL/D11_check.sh")
            script = workspace / relative
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / relative, script)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "sqlcmd"
            mock.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$CATALOG_RESULT"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, exit_code, evidence in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ,
                        "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_RUNALL_MODE": "1",
                        "CATALOG_RESULT": output,
                        "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    result = json.loads(process.stdout)
                    self.assertEqual(result["final_result"], "MANUAL")
                    if evidence:
                        self.assertIn(evidence, result["command_result"])
                    else:
                        self.assertEqual(result["command_result"], "")
                        self.assertIn("권한을 조회할 수 없습니다", process.stdout)
