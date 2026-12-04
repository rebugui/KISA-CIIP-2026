import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "jeus_admin_accounts.py"


class JeusAdminAccountsTests(unittest.TestCase):
    def test_effective_admin_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            xml = root / "accounts.xml"
            admin = root / "admin"
            xml.write_text(
                '<accounts xmlns="http://www.tmaxsoft.com/xml/ns/jeus"><users>'
                '<user><name>administrator</name><password>do-not-print</password></user>'
                '<user><name>ops-prd-control</name></user></users></accounts>'
            )
            for names, expected in (
                ("administrator\n", "VULNERABLE"),
                ("ops-prd-control\n", "GOOD"),
                ("missing\n", "MANUAL"),
                ("", "MANUAL"),
                ("ops-prd-control\nops-prd-control\n", "MANUAL"),
            ):
                with self.subTest(names=names):
                    admin.write_text(names)
                    output = subprocess.check_output([sys.executable, CHECK, xml, admin], text=True)
                    self.assertEqual(output.split()[0], expected)
                    self.assertNotIn("do-not-print", output)
                    self.assertNotIn("administrator", output)

    def test_ambiguous_account_elements_require_review(self):
        password_check = CHECK.with_name("jeus_password_storage.py")
        valid_user = (
            "<user><name>ops-control</name>"
            "<password>{SHA256}AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</password></user>"
        )
        with tempfile.TemporaryDirectory() as directory:
            xml = Path(directory) / "accounts.xml"
            admin = Path(directory) / "admins"
            admin.write_text("ops-control\n")
            for check, users in (
                (CHECK, valid_user + '<user xmlns=""><name>admin</name></user>'),
                (CHECK, valid_user.replace("</name>", '</name><name xmlns="">admin</name>')),
                (CHECK, valid_user.replace("</name>", "<ignored/></name>")),
                (password_check, valid_user.replace("</password>", '</password><password xmlns="">x</password>')),
                (CHECK, valid_user + "</users><users><user><name>admin</name></user>"),
                (password_check, valid_user + "</users><users><user><name>admin</name></user>"),
            ):
                with self.subTest(check=check.name, users=users):
                    xml.write_text(
                        '<accounts xmlns="http://www.tmaxsoft.com/xml/ns/jeus">'
                        f"<users>{users}</users></accounts>"
                    )
                    output = subprocess.check_output([sys.executable, check, xml, admin], text=True)
                    self.assertEqual(output.split()[0], "MANUAL")
