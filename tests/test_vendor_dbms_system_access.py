import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorSystemAccessTests(unittest.TestCase):
    def test_d11_effective_access_evidence(self):
        cases = (
            ("CIIP:D11:COUNT:1:END\nCIIP:D11:ACCOUNT:SYS:END\n", "GOOD"),
            ("CIIP:D11:COUNT:1:END\nCIIP:D11:ACCOUNT:PUBLIC:END\n", "VULNERABLE"),
            ("CIIP:D11:COUNT:2:END\nCIIP:D11:ACCOUNT:SYS:END\n", "MANUAL"),
            ("", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            policy = Path(directory) / "policy"
            policy.write_text("SYS\nPUBLIC\n")
            for vendor in ("Altibase", "Tibero"):
                for rows, expected in cases:
                    with self.subTest(vendor=vendor, rows=rows):
                        evidence.write_text(rows)
                        prefix = f"CIIP_{vendor.upper()}_SYSTEM_TABLE"
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D11_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"{prefix}_ACCESS_EVIDENCE": str(evidence),
                                 f"{prefix}_APPROVED_ADMINS": str(policy)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
