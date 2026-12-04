import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "08.DBMS/mysql/D25_check.sh"


class MysqlPatchEvidenceTests(unittest.TestCase):
    def test_exact_version_and_compatibility_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            mysql = Path(directory) / "mysql"
            mysql.write_text(
                '#!/bin/bash\n'
                'case "${!#}" in\n'
                '    "SELECT VERSION_WITH_UPDATE()")\n'
                '        [[ -n "$TEST_EXACT_VERSION" ]] || exit 1\n'
                '        printf "%s\\n" "$TEST_EXACT_VERSION" ;;\n'
                '    "SELECT VERSION()") printf "%s\\n" "8.4.13" ;;\n'
                '    *) exit 2 ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            mysql.chmod(0o755)
            for exact, expected in (("9.7.4.1", "9.7.4.1"), ("", "8.4.13")):
                with self.subTest(exact=exact):
                    output = subprocess.check_output(
                        ["bash", SCRIPT],
                        env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                             "DBMS_RUNALL_MODE": "1", "TEST_EXACT_VERSION": exact},
                        text=True, timeout=10,
                    )
                    result = json.loads(output)
                    self.assertEqual(result["final_result"], "MANUAL")
                    self.assertEqual(result["command_result"], expected)
