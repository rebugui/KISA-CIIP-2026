import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "08.DBMS/Tibero/D08_check.sh"


class TiberoPasswordHashTests(unittest.TestCase):
    def test_d08_active_mode_and_catalog(self):
        for rows, expected in (
            ("CIIP:D08:LEVEL:0:END\n", "VULNERABLE"),
            ("CIIP:D08:LEVEL:1:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:0:0:0:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:3:0:END\n", "GOOD"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:2:1:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:2:0:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:0:END\nCIIP:D08:LEVEL:1:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:2:END\n", "MANUAL"),
            ("\ufeffCIIP:D08:LEVEL:0:END\r\n", "VULNERABLE"),
            ("\ufeffCIIP:D08:LEVEL:1:END\r\nCIIP:D08:COUNT:2:2:0:END\r\n", "GOOD"),
            ("\ufeffCIIP:D08:LEVEL:1:END\r\nCIIP:D08:COUNT:2:2:0:END\r\n"
             "TBR-99999: test error\r\n", "MANUAL"),
        ):
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory) / "evidence"
                evidence.write_bytes(rows.encode("utf-8"))
                proc = subprocess.run(
                    ["bash", SCRIPT],
                    env={**os.environ, "DBMS_RUNALL_MODE": "1",
                         "CIIP_TIBERO_PASSWORD_HASH_EVIDENCE": str(evidence)},
                    capture_output=True, text=True, check=True, timeout=10,
                )
                record = json.loads(proc.stdout)
                self.assertEqual(record["final_result"], expected)
                if rows in ("CIIP:D08:LEVEL:0:END\n", "CIIP:D08:LEVEL:1:END\n"):
                    self.assertIn("계정 집계 미수집", record["command_result"])
                    self.assertNotIn("전체 계정 0개", record["command_result"])
                elif ":COUNT:0:0:0:" in rows:
                    self.assertIn("전체 계정 0개", record["command_result"])
