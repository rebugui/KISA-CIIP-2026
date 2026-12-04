import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "08.DBMS/mysql/D08_check.sh"


class MysqlPasswordAlgorithmTests(unittest.TestCase):
    def test_catalog_counts_or_query_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            mysql = Path(directory) / "mysql"
            mysql.write_text('#!/bin/bash\nprintf "%s\\n" "$CIIP_TEST_ROWS"\nexit "$CIIP_TEST_EXIT"\n')
            mysql.chmod(0o755)
            for rows, exit_code, expected in (
                ("2\t2\t0", "0", "GOOD"),
                ("2\t1\t1", "0", "VULNERABLE"),
                ("2\t1\t0", "0", "MANUAL"),
                ("0\t0\t0", "0", "MANUAL"),
                ("1\t2\t0", "0", "MANUAL"),
                ("", "1", "MANUAL"),
            ):
                with self.subTest(rows=rows, exit_code=exit_code):
                    result = subprocess.check_output(
                        ["bash", SCRIPT],
                        env={**os.environ, "PATH": f"{directory}:{os.environ['PATH']}",
                             "DBMS_RUNALL_MODE": "1", "DB_PASSWORD": "local-fixture",
                             "CIIP_TEST_ROWS": rows, "CIIP_TEST_EXIT": exit_code},
                        text=True, timeout=10,
                    )
                    self.assertEqual(json.loads(result)["final_result"], expected)
