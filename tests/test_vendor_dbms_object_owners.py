import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorObjectOwnerTests(unittest.TestCase):
    def test_d20_approved_owners(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            approved = Path(directory) / "approved"
            approved.write_text("SYS\nAPP_OWNER\n")
            for vendor in ("Altibase", "Tibero"):
                for rows, expected in (
                    ("CIIP:D20:COUNT:2:END\nCIIP:D20:ACCOUNT:SYS:END\nCIIP:D20:ACCOUNT:APP_OWNER:END\n", "GOOD"),
                    ("CIIP:D20:COUNT:1:END\nCIIP:D20:ACCOUNT:STAFF:END\n", "VULNERABLE"),
                    ("CIIP:D20:COUNT:2:END\nCIIP:D20:ACCOUNT:SYS:END\n", "MANUAL"),
                    ("CIIP:D20:COUNT:0:END\n", "MANUAL"),
                ):
                    with self.subTest(vendor=vendor, rows=rows):
                        evidence.write_text(rows)
                        prefix = f"CIIP_{vendor.upper()}"
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D20_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"{prefix}_OBJECT_OWNER_EVIDENCE": str(evidence),
                                 f"{prefix}_APPROVED_OBJECT_OWNERS": str(approved)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        result = json.loads(proc.stdout)
                        self.assertEqual(result["final_result"], expected)
                        self.assertNotIn("STAFF", proc.stdout)
