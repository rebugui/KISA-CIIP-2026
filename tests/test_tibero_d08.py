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
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:3:0:END\n", "GOOD"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:2:1:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:3:2:0:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:0:END\nCIIP:D08:LEVEL:1:END\n", "MANUAL"),
            ("CIIP:D08:LEVEL:2:END\n", "MANUAL"),
        ):
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as directory:
                evidence = Path(directory) / "evidence"
                evidence.write_text(rows)
                proc = subprocess.run(
                    ["bash", SCRIPT],
                    env={**os.environ, "DBMS_RUNALL_MODE": "1",
                         "CIIP_TIBERO_PASSWORD_HASH_EVIDENCE": str(evidence)},
                    capture_output=True, text=True, check=True, timeout=10,
                )
                self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
