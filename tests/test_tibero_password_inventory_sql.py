from contextlib import closing
from pathlib import Path
import re
import sqlite3
import unittest


SQL_DIR = Path(__file__).resolve().parents[1] / "08.DBMS/Tibero"


class TiberoPasswordInventoryTests(unittest.TestCase):
    def test_default_inheritance_and_password_account_scope(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.create_function("TO_CHAR", 1, str)
            connection.create_function("REGEXP_LIKE", 2, lambda value, pattern: (
                None if value is None else int(re.search(pattern, value) is not None)
            ))
            connection.executescript(
                'CREATE TABLE DBA_USERS (PROFILE, AUTHENTICATION_TYPE);'
                'CREATE TABLE DBA_PROFILES (PROFILE, RESOURCE_NAME, RESOURCE_TYPE, "LIMIT");'
            )
            connection.executemany(
                "INSERT INTO DBA_USERS VALUES (?, ?)",
                [("INHERITED", "PASSWORD"), ("INCOMPLETE", "PASSWORD"), ("MISSING", "EXTERNAL")],
            )
            connection.executemany(
                "INSERT INTO DBA_PROFILES VALUES (?, ?, 'PASSWORD', ?)",
                [
                    ("DEFAULT", "PASSWORD_REUSE_TIME", ".5"),
                    ("DEFAULT", "PASSWORD_REUSE_MAX", "5"),
                    ("DEFAULT", "FAILED_LOGIN_ATTEMPTS", "3"),
                    ("INHERITED", "PASSWORD_REUSE_TIME", "DEFAULT"),
                    ("INHERITED", "PASSWORD_REUSE_MAX", "DEFAULT"),
                    ("INHERITED", "FAILED_LOGIN_ATTEMPTS", "DEFAULT"),
                    ("INCOMPLETE", "PASSWORD_REUSE_MAX", "5"),
                    ("INCOMPLETE", "FAILED_LOGIN_ATTEMPTS", "UNLIMITED"),
                ],
            )
            for filename, expected in (
                ("password_reuse_inventory.sql", "CIIP:D05:COUNT:2:1:0:END"),
                ("login_limit_inventory.sql", "CIIP:D09:COUNT:2:1:1:END"),
            ):
                with self.subTest(filename=filename):
                    query = (SQL_DIR / filename).read_text(encoding="utf-8")
                    self.assertEqual(connection.execute(query).fetchall(), [(expected,)])
            connection.execute(
                'INSERT INTO DBA_PROFILES VALUES (?, ?, ?, ?)',
                ("DEFAULT", "FAILED_LOGIN_ATTEMPTS", "PASSWORD", "UNLIMITED"),
            )
            query = (SQL_DIR / "login_limit_inventory.sql").read_text(encoding="utf-8")
            self.assertEqual(connection.execute(query).fetchall(), [("CIIP:D09:COUNT:2:0:1:END",)])
            connection.execute(
                'INSERT INTO DBA_PROFILES VALUES (?, ?, ?, ?)',
                ("DEFAULT", "PASSWORD_REUSE_TIME", "PASSWORD", "365"),
            )
            query = (SQL_DIR / "password_reuse_inventory.sql").read_text(encoding="utf-8")
            self.assertEqual(connection.execute(query).fetchall(), [("CIIP:D05:COUNT:2:0:0:END",)])
            connection.execute("DELETE FROM DBA_PROFILES WHERE RESOURCE_NAME LIKE 'PASSWORD_REUSE_%'")
            connection.executemany(
                "INSERT INTO DBA_PROFILES VALUES (?, ?, 'PASSWORD', ?)",
                [
                    ("INHERITED", "PASSWORD_REUSE_TIME", "UNLIMITED"),
                    ("INHERITED", "PASSWORD_REUSE_MAX", "5"),
                    ("INCOMPLETE", "PASSWORD_REUSE_TIME", "UNLIMITED"),
                    ("INCOMPLETE", "PASSWORD_REUSE_MAX", "UNLIMITED"),
                ],
            )
            self.assertEqual(connection.execute(query).fetchall(), [("CIIP:D05:COUNT:2:1:0:END",)])
