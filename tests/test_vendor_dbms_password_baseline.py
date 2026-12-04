import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorPasswordBaselineTests(unittest.TestCase):
    def test_d03_policy(self):
        cases = (
            ("30:VERIFY_POLICY", "GOOD"),
            ("90:VERIFY_POLICY", "VULNERABLE"),
            ("UNLIMITED:VERIFY_POLICY", "VULNERABLE"),
            ("30:NULL_VERIFY_FUNCTION", "VULNERABLE"),
            ("30:OTHER_FUNCTION", "MANUAL"),
            ("UNKNOWN:VERIFY_POLICY", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            approved = Path(directory) / "approved"
            approved.write_text("VERIFY_POLICY\n")
            for vendor in ("Altibase", "Tibero"):
                for values, expected in cases:
                    with self.subTest(vendor=vendor, values=values):
                        evidence.write_text("CIIP:D03:COUNT:1:END\n" f"CIIP:D03:ACCOUNT:SYS:{values}:END\n")
                        prefix = f"CIIP_{vendor.upper()}_PASSWORD_POLICY"
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D03_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"{prefix}_EVIDENCE": str(evidence),
                                 f"{prefix}_MAX_DAYS": "60",
                                 f"{prefix}_APPROVED_FUNCTIONS": str(approved)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
