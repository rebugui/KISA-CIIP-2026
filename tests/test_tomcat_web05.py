import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB05_check.sh"


class TomcatCgiTests(unittest.TestCase):
    def test_default_discovery_includes_app_descriptors_without_asserting_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            default = base / "conf/web.xml"
            default.parent.mkdir()
            default.write_text("<web-app/>", encoding="utf-8")
            app = base / "webapps/fixture/WEB-INF/web.xml"
            app.parent.mkdir(parents=True)
            env = {**os.environ, "CATALINA_BASE": directory, "WS_RUNALL_MODE": "1"}

            def inspect(*paths):
                output = subprocess.check_output(
                    ["bash", SCRIPT, *paths], cwd=directory, env=env, timeout=15,
                    stderr=subprocess.PIPE,
                )
                return json.loads(output[output.index(b"{"):])

            self.assertEqual(inspect()["final_result"], "MANUAL")
            self.assertEqual(inspect(default)["final_result"], "GOOD")
            app.write_text(
                "<web-app><servlet><servlet-name>fixture</servlet-name>"
                "<servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class>"
                "</servlet><servlet-mapping><servlet-name>fixture</servlet-name>"
                "<url-pattern>/cgi/*</url-pattern></servlet-mapping></web-app>",
                encoding="utf-8",
            )
            observed = inspect()
            self.assertEqual(observed["final_result"], "MANUAL")
            self.assertIn("범위=partial; 확인=2; 활성=1", observed["command_result"])
            self.assertIn("업로드 경로", observed["inspection"]["summary"])
