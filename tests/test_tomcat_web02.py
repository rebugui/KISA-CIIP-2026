import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB02_check.sh"


class TomcatManagerPasswordTests(unittest.TestCase):
    def test_inventory_counts_inherited_roles_and_omits_credentials(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "conf"
            config.mkdir()
            users = config / "tomcat-users.xml"
            users.write_text(
                '<tomcat-users xmlns="http://tomcat.apache.org/xml">'
                '<group groupname="ops" roles="manager-status"/>'
                '<user username="fixture-admin" groups="ops" password="fixture-secret"/>'
                '<user username="fixture-empty" roles="manager-gui" password=""/>'
                '<user username="fixture-missing" roles="admin-gui"/>'
                '<user username="fixture-normal" roles="application"/>'
                '</tomcat-users>',
                encoding="utf-8",
            )
            env = {**os.environ, "CATALINA_BASE": directory, "WS_RUNALL_MODE": "1"}
            output = subprocess.check_output(["bash", SCRIPT], cwd=directory, env=env, timeout=15)
            self.assertNotIn(b"fixture-secret", output)
            self.assertNotIn(b"fixture-admin", output)
            report = json.loads(output)
            self.assertEqual(report["final_result"], "MANUAL")
            self.assertIn("관리 계정 3건", report["command_result"])
            self.assertIn("빈 값 2건", report["command_result"])
            users.write_text("<tomcat-users>", encoding="utf-8")
            output = subprocess.check_output(["bash", SCRIPT], cwd=directory, env=env, timeout=15)
            invalid = json.loads(output)
            self.assertEqual(invalid["final_result"], "MANUAL")
            self.assertEqual(invalid["command_result"], "")


    def test_credential_handler_inventory_reports_only_algorithm_counts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            users = root / "tomcat-users.xml"
            users.write_text("<tomcat-users/>", encoding="utf-8")
            config = root / "context.xml"
            config.write_text(
                '<Context><Realm>'
                '<CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="SHA-256"/>'
                '<Realm><CredentialHandler className="org.apache.catalina.realm.MessageDigestCredentialHandler" algorithm="SHA-1"/>'
                '<CredentialHandler className="example.Custom" algorithm="fixture-private"/></Realm>'
                '</Realm></Context>',
                encoding="utf-8",
            )
            env = {**os.environ, "WS_RUNALL_MODE": "1"}

            def run_check():
                output = subprocess.check_output(
                    ["bash", SCRIPT, users, config], cwd=root, env=env, timeout=15,
                )
                self.assertNotIn(b"fixture-private", output)
                return json.loads(output)

            report = run_check()
            self.assertEqual(report["final_result"], "MANUAL")
            self.assertIn("SHA-256 이상 1건, MD5·SHA-1 1건, 기타 1건", report["command_result"])
            config.write_text("<Context>", encoding="utf-8")
            report = run_check()
            self.assertEqual(report["final_result"], "MANUAL")
            self.assertIn("CredentialHandler 서술자 확인 실패", report["command_result"])
