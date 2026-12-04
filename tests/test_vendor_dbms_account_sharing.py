import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorAccountSharingTests(unittest.TestCase):
    def test_d06_classification(self):
        with tempfile.TemporaryDirectory() as directory:
            catalog = Path(directory) / "accounts"
            complete = "CIIP:D02:COUNT:2:END\nCIIP:D02:ACCOUNT:SYS:END\nCIIP:D02:ACCOUNT:APP:END\n"
            usage = Path(directory) / "usage"
            for vendor, client_error in (
                ("Altibase", "[ERR-91020 : No Connection State]"),
                ("Tibero", "TBR-7071: Insufficient privileges."),
            ):
                for rows, expected, tail in (
                    ("SYS\tINDIVIDUAL\nAPP\tNON_INTERACTIVE\n", "GOOD", ""),
                    ("SYS\tINDIVIDUAL\nAPP\tNON_INTERACTIVE\n", "MANUAL", "\ufeff" + client_error),
                    ("SYS\tINDIVIDUAL\nAPP\tNON_INTERACTIVE\n", "MANUAL", "CIIP:D02\n"),
                    ("SYS\tINDIVIDUAL\nAPP\tNON_INTERACTIVE\n", "MANUAL", client_error),
                    ("SYS\tSHARED\n", "MANUAL", client_error),
                    ("SYS\tSHARED\n", "VULNERABLE", ""),
                    ("SYS\tINDIVIDUAL\n", "MANUAL", ""),
                    ("SYS\tINDIVIDUAL\nAPP\tUNKNOWN\n", "MANUAL", ""),
                    ("SYS\tINDIVIDUAL\nSYS\tSHARED\n", "MANUAL", ""),
                    ("SYS\tINDIVIDUAL\nSTALE\tSHARED\n", "MANUAL", ""),
                ):
                    with self.subTest(vendor=vendor, rows=rows, catalog_tail=tail):
                        inventory = complete
                        if vendor == "Altibase":
                            inventory = complete.replace("COUNT:2", "COUNT:3") + "CIIP:D02:ACCOUNT:SYSTEM_:END\n"
                        catalog.write_text(inventory + tail)
                        usage.write_text(rows + ("SYSTEM_\tNON_INTERACTIVE\n" if vendor == "Altibase" else ""))
                        prefix = f"CIIP_{vendor.upper()}"
                        proc = subprocess.run(
                            ["bash", ROOT / "08.DBMS" / vendor / "D06_check.sh"],
                            env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                 f"{prefix}_ACCOUNT_EVIDENCE": str(catalog),
                                 f"{prefix}_ACCOUNT_USAGE_EVIDENCE": str(usage)},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
                        if vendor == "Altibase" and expected == "GOOD":
                            catalog.write_text(complete)
                            usage.write_text(rows)
                            missing_required = subprocess.run(
                                proc.args, env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                                f"{prefix}_ACCOUNT_EVIDENCE": str(catalog),
                                                f"{prefix}_ACCOUNT_USAGE_EVIDENCE": str(usage)},
                                capture_output=True, text=True, check=True, timeout=10,
                            )
                            self.assertEqual(json.loads(missing_required.stdout)["final_result"], "MANUAL")
