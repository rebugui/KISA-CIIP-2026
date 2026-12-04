import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorDefaultAccountTests(unittest.TestCase):
    def test_d01_default_account_evidence(self):
        cases = (
            ("CIIP:D01:COUNT:1:END\nCIIP:D01:CHANGED:SYS:END\n", "GOOD"),
            ("CIIP:D01:COUNT:1:END\nCIIP:D01:LOCKED:SYS:END\n", "GOOD"),
            ("CIIP:D01:COUNT:1:END\nCIIP:D01:UNCHANGED:SYS:END\n", "VULNERABLE"),
            ("CIIP:D01:COUNT:1:END\nCIIP:D01:UNKNOWN:SYS:END\n", "MANUAL"),
            ("CIIP:D01:COUNT:1:END\nCIIP:D01:LOCKED:OTHER:END\n", "MANUAL"),
            ("CIIP:D01:COUNT:2:END\nCIIP:D01:CHANGED:SYS:END\n", "MANUAL"),
            ("CIIP:D01:COUNT:2:END\nCIIP:D01:LOCKED:SYS:END\nCIIP:D01:UNCHANGED:SYS:END\n", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            for vendor in ("Altibase", "Tibero"):
                vendor_cases = list(cases)
                if vendor == "Altibase":
                    vendor_cases = [
                        (rows.replace("COUNT:1", "COUNT:2") + "CIIP:D01:LOCKED:SYSTEM_:END\n", expected)
                        if expected == "GOOD" else (rows, expected)
                        for rows, expected in cases
                    ]
                    vendor_cases.extend((
                        ("CIIP:D01:COUNT:1:END\nCIIP:D01:CHANGED:SYS:END\n", "MANUAL"),
                        ("CIIP:D01:COUNT:2:END\nCIIP:D01:CHANGED:SYS:END\n"
                         "CIIP:D01:UNCHANGED:SYSTEM_:END\n", "VULNERABLE"),
                    ))
                for rows, expected in vendor_cases:
                    with self.subTest(vendor=vendor, rows=rows):
                        evidence.write_text(rows)
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D01_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"CIIP_{vendor.upper()}_DEFAULT_ACCOUNT_EVIDENCE": str(evidence)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
