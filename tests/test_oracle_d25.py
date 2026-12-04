import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OraclePatchEvidenceTests(unittest.TestCase):
    def test_catalog_result(self):
        version = "CIIP:D25:VERSION:23.26.3.0.0:END"
        cases = (
            (version, 0, "23.26.3.0.0", "GOOD"),
            (version, 0, "23.26.4.0.0", "VULNERABLE"),
            (version, 0, "", "MANUAL"),
            (version, 1, "23.26.3.0.0", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            relative = Path("08.DBMS/Oracle/D25_check.sh")
            script = workspace / relative
            shutil.copytree(ROOT / relative.parent, script.parent, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", workspace / "lib")
            mock = workspace / "sqlplus"
            mock.write_text(
                '#!/bin/sh\n[ "$*" = "-L -s /nolog" ] || exit 2\n'
                'sql=$(cat)\n'
                'case "$sql" in *dba_registry_sqlpatch*) output=CIIP:D25:PATCH:0:END;; *) output="$CATALOG_RESULT";; esac\n'
                'printf "%s\\n" "$output"\nexit "$CATALOG_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            for output, exit_code, approved, expected in cases:
                with self.subTest(output=output, exit_code=exit_code):
                    env = {
                        **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                        "DBMS_HOST": "localhost", "DBMS_PORT": "1521",
                        "DBMS_USER": "system", "DBMS_PASSWORD": "test-credential",
                        "DBMS_SID": "FREEPDB1", "DBMS_RUNALL_MODE": "1",
                        "CIIP_ORACLE_APPROVED_BUILD": approved,
                        "CATALOG_RESULT": output, "CATALOG_EXIT": str(exit_code),
                    }
                    process = subprocess.run(
                        ["bash", str(script)], env=env, capture_output=True, text=True, check=True,
                    )
                    self.assertNotIn(env["DBMS_PASSWORD"], process.stdout)
                    self.assertEqual(json.loads(process.stdout)["final_result"], expected)
