import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorAuditPolicyTests(unittest.TestCase):
    def test_d26_utf8_bom_does_not_hide_client_errors(self):
        valid = "CIIP:D26:STORAGE:ENABLED:END\r\nCIIP:D26:POLICY:MATCH:END\r\n"
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "evidence"
            for vendor, error in (
                ("Altibase", "[ERR-91020 : No Connection State]"),
                ("Tibero", "TBR-7071: Insufficient privileges."),
            ):
                for content, expected in (
                    ("\ufeff" + valid, "GOOD"),
                    ("\ufeff" + error + "\r\n" + valid, "MANUAL"),
                    (valid + "\ufeff" + error + "\r\n", "MANUAL"),
                    ("\ufeff\ufeff" + valid, "MANUAL"),
                ):
                    with self.subTest(vendor=vendor, content=content):
                        snapshot.write_bytes(content.encode("utf-8"))
                        output = subprocess.check_output(
                            ["bash", ROOT / "08.DBMS" / vendor / "D26_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"CIIP_{vendor.upper()}_AUDIT_POLICY_EVIDENCE": str(snapshot)},
                            text=True, timeout=10,
                        )
                        self.assertEqual(json.loads(output)["final_result"], expected)

    def test_d26_active_storage_and_policy(self):
        cases = (
            ("DISABLED", "", "VULNERABLE", False),
            ("ENABLED", "", "MANUAL", False),
            ("ENABLED", "MATCH", "GOOD", False),
            ("ENABLED", "MATCH", "MANUAL", True),
            ("ENABLED", "GAP", "VULNERABLE", False),
            ("ENABLED", "UNKNOWN", "MANUAL", False),
            ("", "MATCH", "MANUAL", False),
            ("INVALID", "MATCH", "MANUAL", False),
        )
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "evidence"
            for vendor in ("Altibase", "Tibero"):
                for storage, policy, expected, client_error in cases:
                    with self.subTest(vendor=vendor, storage=storage, policy=policy, client_error=client_error):
                        error = ""
                        if client_error:
                            error = ("[ERR-91020 : No Connection State]\n" if vendor == "Altibase"
                                     else "TBR-7071: Insufficient privileges.\n")
                        snapshot.write_text(
                            (f"CIIP:D26:STORAGE:{storage}:END\n" if storage else "") +
                            (f"CIIP:D26:POLICY:{policy}:END\n" if policy else "") + error
                        )
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D26_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"CIIP_{vendor.upper()}_AUDIT_POLICY_EVIDENCE": str(snapshot)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
