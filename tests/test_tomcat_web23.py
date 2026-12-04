import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB23_check.sh"


class TomcatLdapTests(unittest.TestCase):
    def test_scope_and_application_realm_are_reported_without_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            conf = base / "conf"
            conf.mkdir()
            server = conf / "server.xml"
            server.write_text("<Server/>", encoding="utf-8")
            context = conf / "context.xml"
            context.write_text("<Context/>", encoding="utf-8")
            app = base / "webapps/ROOT/META-INF"
            app.mkdir(parents=True)
            (app / "context.xml").write_text(
                '<Context><Realm className="org.apache.catalina.realm.JNDIRealm" '
                'connectionURL="ldap://example.test/" connectionPassword="fixture-secret"/>'
                '</Context>',
                encoding="utf-8",
            )
            env = {
                **os.environ,
                "CATALINA_BASE": directory,
                "CIIP_TOMCAT_LDAP_SCOPE": "complete",
                "WS_RUNALL_MODE": "1",
            }

            def report(*paths):
                output = subprocess.check_output(
                    ["bash", SCRIPT, *paths], cwd=directory, env=env, timeout=15,
                )
                self.assertNotIn(b"fixture-secret", output)
                self.assertNotIn(b"ldap://example.test", output)
                return json.loads(output)

            detected = report()
            self.assertEqual(detected["final_result"], "MANUAL")
            self.assertIn("LDAP Realm 1건", detected["command_result"])
            self.assertIn("기존 계정", detected["inspection"]["summary"])
            # Explicit, independently reviewed configuration for a deployment without a Realm.
            self.assertEqual(report(server, context)["final_result"], "GOOD")
            self.assertEqual(report(server, conf / "missing.xml")["final_result"], "MANUAL")
