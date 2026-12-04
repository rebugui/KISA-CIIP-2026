import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB01_check.sh"


class TomcatManagerAccountTests(unittest.TestCase):
    def test_management_roles_and_scope_without_credentials_in_output(self):
        with tempfile.TemporaryDirectory() as directory:
            conf = Path(directory) / "conf"
            conf.mkdir()
            users = conf / "tomcat-users.xml"
            env = {
                **os.environ,
                "CATALINA_BASE": directory,
                "CIIP_TOMCAT_MANAGER_SCOPE": "complete",
                "WS_RUNALL_MODE": "1",
            }
            cases = (
                ('<user username="admin" groups="ops" password="fixture-secret"/>', "VULNERABLE"),
                ('<user username="tomcat" roles="manager-status"/>', "VULNERABLE"),
                ('<!-- <user username="admin" groups="ops"/> -->', "GOOD"),
                ('<user username="admin" roles="ordinary-user"/>', "GOOD"),
                ('<user username="admin-operations" groups="ops"/>', "GOOD"),
            )
            for index, (entry, expected) in enumerate(cases):
                with self.subTest(expected=expected, case=index):
                    users.write_text(
                        '<tomcat-users xmlns="http://tomcat.apache.org/xml">'
                        '<group groupname="ops" roles="manager-status"/>'
                        + entry + '</tomcat-users>',
                        encoding="utf-8",
                    )
                    result = subprocess.check_output(
                        ["bash", SCRIPT], cwd=directory, env=env, timeout=15,
                    )
                    self.assertNotIn(b"fixture-secret", result)
                    self.assertEqual(json.loads(result)["final_result"], expected)
            partial = subprocess.check_output(
                ["bash", SCRIPT], cwd=directory,
                env={**env, "CIIP_TOMCAT_MANAGER_SCOPE": ""}, timeout=15,
            )
            self.assertEqual(json.loads(partial)["final_result"], "MANUAL")
