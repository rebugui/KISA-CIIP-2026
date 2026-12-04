import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB17_check.sh"


class TomcatContextTests(unittest.TestCase):
    def test_host_descriptor_is_discovered_and_requires_business_review(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            host = base / "conf/Catalina/localhost"
            host.mkdir(parents=True)
            server = base / "conf/server.xml"
            server.write_text("<Server/>", encoding="utf-8")
            default_context = base / "conf/context.xml"
            default_context.write_text("<Context/>", encoding="utf-8")
            app = host / "app.xml"
            app.write_text('<Context docBase="/srv/fixture-private"/>', encoding="utf-8")
            env = {
                **os.environ,
                "CATALINA_BASE": directory,
                "CIIP_TOMCAT_CONTEXT_SCOPE": "complete",
                "WS_RUNALL_MODE": "1",
            }

            def inspect(*paths):
                output = subprocess.check_output(
                    ["bash", SCRIPT, *paths], cwd=base, env=env, timeout=15,
                )
                self.assertNotIn(b"/srv/fixture-private", output)
                return json.loads(output)

            report = inspect()
            self.assertEqual(report["final_result"], "MANUAL")
            self.assertIn("Context 경로 1건", report["command_result"])
            app.write_text("<Context>", encoding="utf-8")
            self.assertEqual(inspect(server, default_context, app)["final_result"], "MANUAL")
            app.write_text("<Context/>", encoding="utf-8")
            self.assertEqual(inspect()["final_result"], "MANUAL")
            self.assertEqual(inspect(server, default_context, app)["final_result"], "GOOD")
