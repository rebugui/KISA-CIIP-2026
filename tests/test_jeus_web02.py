import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/JEUS/WEB02_check.sh"


class JeusPasswordStorageTests(unittest.TestCase):
    def test_password_storage_verdicts(self):
        with tempfile.TemporaryDirectory() as directory:
            descriptor = Path(directory) / "accounts.xml"
            admins = Path(directory) / "admins"
            admins.write_text("ciip-operator\n")
            for stored, expected in (
                ("fixture-plaintext", "VULNERABLE"),
                ("{base64}Zml4dHVyZQ==", "VULNERABLE"),
                ("{SHA}AAAAAAAAAAAAAAAAAAAAAAAAAAA=", "VULNERABLE"),
                ("{AES}opaque-fixture-value", "MANUAL"),
                ("{SHA-256}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "GOOD"),
                ("{SHA-256}invalid", "MANUAL"),
                ("{SHA--256}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "MANUAL"),
                ("{S-H-A-256}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "MANUAL"),
                ("{SHA-256}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=", "MANUAL"),
                ("{SSHA}opaque-fixture-value", "MANUAL"),
                (None, "MANUAL"),
            ):
                with self.subTest(expected=expected):
                    password = f"<password>{stored}</password>" if stored else ""
                    descriptor.write_text(
                        f"<accounts><users><user><name>ciip-operator</name>{password}</user></users></accounts>"
                    )
                    output = subprocess.check_output(
                        ["bash", SCRIPT, descriptor, admins],
                        env={**os.environ, "WS_RUNALL_MODE": "1"}, text=True,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)
                    self.assertNotIn("ciip-operator", output)
                    if stored:
                        self.assertNotIn(stored, output)
