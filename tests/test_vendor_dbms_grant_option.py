import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorGrantOptionTests(unittest.TestCase):
    def test_d21_catalog_evidence(self):
        cases = (
            ("0", [], "GOOD", False, True),
            ("1", ["SYS"], "GOOD", False, True),
            ("1", ["UNAPPROVED"], "VULNERABLE", False, True),
            ("1", ["PUBLIC"], "VULNERABLE", False, True),
            ("2", ["PUBLIC", "UNAPPROVED"], "VULNERABLE", False, True),
            ("2", ["SYS"], "MANUAL", False, True),
            ("1", [], "MANUAL", False, True),
            ("0", [], "MANUAL", True, True),
            ("1", ["SYS"], "MANUAL", True, True),
            ("0", [], "GOOD", False, False),
            ("1", ["SYS"], "MANUAL", False, False),
            ("1", ["PUBLIC"], "VULNERABLE", False, False),
            ("2", ["PUBLIC", "SYS"], "VULNERABLE", False, False),
            ("2", ["PUBLIC"], "MANUAL", False, False),
            ("1", ["PUBLIC"], "MANUAL", True, False),
            ("0", [], "MANUAL", True, False),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence"
            approved = Path(directory) / "approved"
            approved.write_text("SYS\nPUBLIC\n")
            for vendor in ("Altibase", "Tibero"):
                for count, accounts, expected, client_error, has_policy in cases:
                    with self.subTest(vendor=vendor, count=count, accounts=accounts, client_error=client_error):
                        rows = [f"CIIP:D21:COUNT:{count}:END"]
                        rows.extend(f"CIIP:D21:ACCOUNT:{account}:END" for account in accounts)
                        if client_error:
                            rows.append("[ERR-91020 : No Connection State]" if vendor == "Altibase"
                                        else "TBR-7071: Insufficient privileges.")
                        evidence.write_text("\n".join(rows) + "\n")
                        prefix = f"CIIP_{vendor.upper()}_GRANT_OPTION"
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D21_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"{prefix}_EVIDENCE": str(evidence),
                                 f"{prefix}_APPROVED_ADMINS": str(approved) if has_policy else ""},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        result = json.loads(proc.stdout)
                        self.assertEqual(result["final_result"], expected)
                        if "PUBLIC" in accounts and expected == "VULNERABLE":
                            self.assertIn("PUBLIC 재부여 권한 1건", result["command_result"])
                            if has_policy:
                                unapproved = accounts.count("UNAPPROVED")
                                self.assertIn(f"승인 목록에 없는 항목 {unapproved}건", result["command_result"])
