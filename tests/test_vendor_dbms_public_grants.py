import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorPublicGrantTests(unittest.TestCase):
    def test_d18_evidence(self):
        cases = (
            ("Altibase", "0:0", "GOOD"),
            ("Altibase", "0:4", "MANUAL"),
            ("Altibase", "1:1", "MANUAL"),
            ("Tibero", "0:0", "GOOD"),
            ("Tibero", "1:1", "VULNERABLE"),
            ("Tibero", "0:2", "MANUAL"),
            ("Tibero", "2:1", "MANUAL"),
            ("Tibero", None, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "evidence"
            for vendor, counts, expected in cases:
                with self.subTest(vendor=vendor, counts=counts):
                    snapshot.write_text(f"CIIP:D18:COUNT:{counts}:END\n" if counts else "")
                    proc = subprocess.run(
                        ["bash", ROOT / "08.DBMS" / vendor / "D18_check.sh"],
                        env={**os.environ, "DBMS_RUNALL_MODE": "1",
                             f"CIIP_{vendor.upper()}_PUBLIC_GRANT_EVIDENCE": str(snapshot)},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    result = json.loads(proc.stdout)
                    self.assertEqual(result["item_id"], "D-18")
                    self.assertEqual(result["final_result"], expected)
