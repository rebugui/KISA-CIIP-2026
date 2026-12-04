from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VendorDbmsAccountTests(unittest.TestCase):
    def test_altibase_account_query_keeps_users_and_excludes_custom_roles(self):
        query = ROOT / "08.DBMS" / "Altibase" / "account_inventory.sql"
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            connection.execute("CREATE TABLE SYSTEM_.SYS_USERS_ (USER_NAME TEXT, USER_TYPE TEXT)")
            connection.executemany(
                "INSERT INTO SYSTEM_.SYS_USERS_ VALUES (?, ?)",
                [("SYS", "U"), ("SYSTEM_", "U"), ("PUBLIC", "R"), ("APP", "U"), ("APP_ROLE", "R")],
            )
            rows = connection.execute(query.read_text(encoding="utf-8")).fetchall()
        self.assertCountEqual(rows, [
            ("CIIP:D02:COUNT:4:END",),
            ("CIIP:D02:ACCOUNT:SYS:END",),
            ("CIIP:D02:ACCOUNT:SYSTEM_:END",),
            ("CIIP:D02:ACCOUNT:PUBLIC:END",),
            ("CIIP:D02:ACCOUNT:APP:END",),
        ])

    def test_inventory_requires_complete_evidence_and_approval(self):
        for product in ("Altibase", "Tibero"):
            for item, field, anchor in (("D02", "ACCOUNT", "SYS"), ("D04", "GRANT", "SYS|BUILTIN")):
                self.assert_inventory(product, item, field, anchor)

    def assert_inventory(self, product, item, field, anchor):
        for rows, approved, expected in (
            ("CIIP:D02:COUNT:1:END\n CIIP:D02:ACCOUNT:SYS:END  \n", "SYS\n", "GOOD"),
            ("CIIP:D02:COUNT:2:END\nCIIP:D02:ACCOUNT:SYS:END\n"
             "CIIP:D02:ACCOUNT:OTHER:END\n", "SYS\n", "VULNERABLE"),
            ("CIIP:D02:COUNT:2:END\nCIIP:D02:ACCOUNT:SYS:END\n", "SYS\n", "MANUAL"),
            ("CIIP:D02:COUNT:1:END\nCIIP:D02:ACCOUNT:SYS:END\n", None, "MANUAL"),
        ):
            with self.subTest(product=product, expected=expected), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("08.DBMS") / product / f"{item}_check.sh"
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                inventory = root / "inventory.txt"
                extra = "OTHER" if item == "D02" else "OTHER|ROLE:DBA"
                frame = "D04ADMIN" if item == "D04" else item
                evidence = (rows.replace("D02", frame).replace("ACCOUNT:", field + ":")
                            .replace(":SYS:END", f":{anchor}:END")
                            .replace(":OTHER:END", f":{extra}:END"))
                if product == "Altibase":
                    required_account = "SYSTEM_|BUILTIN" if item == "D04" else "SYSTEM_"
                    header, separator, rest = evidence.partition("\n")
                    prefix, count, end = header.rsplit(":", 2)
                    evidence = (f"{prefix}:{int(count) + 1}:{end}{separator}{rest}"
                                f"CIIP:{frame}:{field}:{required_account}:END\n")
                inventory.write_text(evidence)
                policy = root / "policy.txt"
                if approved is not None:
                    approved_entries = approved.replace("SYS", anchor)
                    if product == "Altibase":
                        approved_entries += required_account + "\n"
                    policy.write_text(approved_entries)
                prefix = f"CIIP_{product.upper()}"
                result = subprocess.run(
                    ["bash", str(script)],
                    env={**os.environ, "DBMS_RUNALL_MODE": "1",
                         f"{prefix}_{'ACCOUNT' if item == 'D02' else 'GRANT'}_EVIDENCE": str(inventory),
                         f"{prefix}_APPROVED_{'ACCOUNTS' if item == 'D02' else 'GRANTS'}": str(policy)},
                    capture_output=True, check=True, text=True, timeout=10,
                )
                record = json.loads(result.stdout)
                self.assertEqual(record["item_id"], f"D-{item[1:]}")
                self.assertEqual(record["final_result"], expected)
                self.assertNotIn("OTHER", result.stdout)
