from contextlib import closing
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PRODUCT = Path("08.DBMS/Altibase")
SQL_DIR = ROOT / PRODUCT


def create_reuse_limits_catalog(connection):
    connection.create_function("REGEXP_LIKE", 2, lambda value, pattern: bool(value and re.search(pattern, value)))
    connection.create_function("TO_NUMBER", 1, int)
    connection.execute("CREATE TABLE SYSTEM_.SYS_PASSWORD_LIMITS_ (USER_NAME, PASSWORD_REUSE_TIME)")


class AltibasePasswordInventoryTests(unittest.TestCase):
    def test_time_only_reuse_restriction_counts_when_documented_in_catalog(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            create_reuse_limits_catalog(connection)
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_TYPE, ACCOUNT_LOCK, PASSWORD_LIMIT_FLAG, PASSWORD_REUSE_MAX, USER_NAME)"
            )
            connection.execute("INSERT INTO SYSTEM_.DBA_USERS_ VALUES ('U', 'N', 'T', 0, 'APP')")
            query = (SQL_DIR / "password_reuse_inventory.sql").read_text()
            for value, limited, unrestricted in (
                ("30 day", 1, 0), ("0 day", 0, 0), ("3651 day", 0, 0), ("unlimited", 0, 1),
            ):
                with self.subTest(value=value):
                    connection.execute("DELETE FROM SYSTEM_.SYS_PASSWORD_LIMITS_")
                    connection.execute("INSERT INTO SYSTEM_.SYS_PASSWORD_LIMITS_ VALUES ('APP', ?)", (value,))
                    self.assertEqual(
                        connection.execute(query).fetchall(),
                        [(f"CIIP:D05:COUNT:1:{limited}:{unrestricted}:END",)],
                    )

    def test_active_password_policy_with_zero_lifetime_is_unlimited(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_NAME, USER_TYPE, PASSWORD_LIMIT_FLAG, PASSWORD_LIFE_TIME, PASSWORD_VERIFY_FUNCTION)"
            )
            connection.execute("INSERT INTO SYSTEM_.DBA_USERS_ VALUES ('SYS', 'U', 'T', 0, 'CHECK_PASSWORD')")
            query = (SQL_DIR / "password_baseline_inventory.sql").read_text(encoding="utf-8")
            self.assertEqual({row for (row,) in connection.execute(query)}, {
                "CIIP:D03:COUNT:1:END", "CIIP:D03:ACCOUNT:SYS:UNLIMITED:CHECK_PASSWORD:END",
            })

    def test_password_exports_exclude_the_metadata_owner(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            create_reuse_limits_catalog(connection)
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_NAME, USER_TYPE, ACCOUNT_LOCK, PASSWORD_LIMIT_FLAG, PASSWORD_REUSE_MAX, "
                "FAILED_LOGIN_ATTEMPTS, PASSWORD_LIFE_TIME, PASSWORD_VERIFY_FUNCTION)"
            )
            connection.executemany(
                "INSERT INTO SYSTEM_.DBA_USERS_ VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [("SYSTEM_", "U", "N", "F", 0, 0, 0, None),
                 ("SYS", "U", "N", "T", 5, 5, 90, "CHECK_PASSWORD")],
            )
            for inventory, expected in (
                ("password_reuse_inventory.sql", {"CIIP:D05:COUNT:1:1:0:END"}),
                ("login_limit_inventory.sql", {"CIIP:D09:COUNT:1:1:0:END"}),
                ("password_baseline_inventory.sql", {
                    "CIIP:D03:COUNT:1:END", "CIIP:D03:ACCOUNT:SYS:90:CHECK_PASSWORD:END",
                }),
            ):
                with self.subTest(inventory=inventory):
                    query = (SQL_DIR / inventory).read_text(encoding="utf-8")
                    self.assertEqual({row for (row,) in connection.execute(query)}, expected)

    def test_sql_evidence_reaches_the_diagnosis_scripts(self):
        with tempfile.TemporaryDirectory() as temporary, closing(sqlite3.connect(":memory:")) as connection:
            root = Path(temporary)
            destination = root / PRODUCT
            shutil.copytree(SQL_DIR, destination, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", root / "lib")
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            create_reuse_limits_catalog(connection)
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_TYPE, ACCOUNT_LOCK, PASSWORD_LIMIT_FLAG, PASSWORD_REUSE_MAX, FAILED_LOGIN_ATTEMPTS, USER_NAME)"
            )
            for locked, flag, expected in (("N", "T", "GOOD"), ("N", "F", "VULNERABLE"), ("L", "F", "MANUAL")):
                connection.execute("DELETE FROM SYSTEM_.DBA_USERS_")
                connection.execute("INSERT INTO SYSTEM_.DBA_USERS_ VALUES ('U', ?, ?, 5, 5, 'APP_USER')", (locked, flag))
                for check, inventory, variable in (
                    ("D05", "password_reuse_inventory.sql", "PASSWORD_REUSE"),
                    ("D09", "login_limit_inventory.sql", "LOGIN_LIMIT"),
                ):
                    with self.subTest(check=check, locked=locked, flag=flag):
                        (row,), = connection.execute((SQL_DIR / inventory).read_text(encoding="utf-8")).fetchall()
                        evidence = root / "evidence.txt"
                        evidence.write_text(row + "\n", encoding="utf-8")
                        output = subprocess.check_output(
                            ["bash", str(destination / f"{check}_check.sh")],
                            env={"PATH": os.environ["PATH"], "DBMS_RUNALL_MODE": "1",
                                 f"CIIP_ALTIBASE_{variable}_EVIDENCE": str(evidence)},
                            text=True, timeout=10,
                        )
                        self.assertEqual(json.loads(output)["final_result"], expected)

    def test_disabled_policy_on_login_capable_account_counts_as_unlimited(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_TYPE, ACCOUNT_LOCK, PASSWORD_LIMIT_FLAG, FAILED_LOGIN_ATTEMPTS, USER_NAME)"
            )
            connection.executemany(
                "INSERT INTO SYSTEM_.DBA_USERS_ VALUES (?, ?, ?, ?, 'APP_USER')",
                [
                    ("U", "N", "T", 5),
                    ("U", "N", "T", 0),
                    ("U", "N", "F", 5),
                    ("U", "L", "F", 5),
                    ("U", "N", None, None),
                    ("R", "N", "F", 5),
                ],
            )
            query = (SQL_DIR / "login_limit_inventory.sql").read_text(encoding="utf-8")
            self.assertEqual(connection.execute(query).fetchall(),
                             [("CIIP:D09:COUNT:5:1:2:END",)])

    def test_disabled_policy_on_login_capable_account_counts_as_unrestricted_reuse(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.execute("ATTACH DATABASE ':memory:' AS SYSTEM_")
            create_reuse_limits_catalog(connection)
            connection.execute(
                "CREATE TABLE SYSTEM_.DBA_USERS_ "
                "(USER_TYPE, ACCOUNT_LOCK, PASSWORD_LIMIT_FLAG, PASSWORD_REUSE_MAX, USER_NAME)"
            )
            connection.executemany(
                "INSERT INTO SYSTEM_.DBA_USERS_ VALUES (?, ?, ?, ?, 'APP_USER')",
                [("U", "N", "T", 5), ("U", "N", "F", 5), ("U", "L", "F", 5),
                 ("U", "N", "T", 0), ("R", "N", "F", 5)],
            )
            query = (SQL_DIR / "password_reuse_inventory.sql").read_text(encoding="utf-8")
            self.assertEqual(connection.execute(query).fetchall(), [("CIIP:D05:COUNT:4:1:1:END",)])
