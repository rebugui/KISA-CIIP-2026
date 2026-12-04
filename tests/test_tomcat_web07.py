import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB07_check.sh"


class TomcatDefaultContentTests(unittest.TestCase):
    def test_default_root_must_be_present_in_the_deployed_appbase(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "home"
            base = Path(directory) / "instance"
            reference = home / "webapps.dist/ROOT/index.jsp"
            reference.parent.mkdir(parents=True)
            reference.write_text("vendor default page\n", encoding="utf-8")
            marker = home / "bin/catalina.sh"
            marker.parent.mkdir()
            marker.write_text("#!/bin/sh\n", encoding="utf-8")
            marker.chmod(0o755)
            appbase = base / "webapps"
            appbase.mkdir(parents=True)
            deployed = appbase / "ROOT/index.jsp"
            env = {
                **os.environ,
                "CATALINA_HOME": str(home),
                "CATALINA_BASE": str(base),
                "CIIP_TOMCAT_WEBAPPS_DIR": str(appbase),
                "WS_RUNALL_MODE": "1",
            }

            def verdict():
                output = subprocess.check_output(["bash", SCRIPT], cwd=base, env=env, timeout=15)
                return json.loads(output)["final_result"]

            self.assertEqual(verdict(), "GOOD")
            deployed.parent.mkdir()
            deployed.write_bytes(reference.read_bytes())
            self.assertEqual(verdict(), "VULNERABLE")
            deployed.write_text("application page\n", encoding="utf-8")
            self.assertEqual(verdict(), "GOOD")


            env.pop("CIIP_TOMCAT_WEBAPPS_DIR")
            (base / "conf").mkdir()
            descriptor = base / "conf/server.xml"
            custom = base / "custom apps"
            custom.mkdir()
            descriptor.write_text(
                '<Server><Service><Engine><Host appBase="webapps"/>'
                '<Host appBase="custom apps"/><Host appBase="${unresolved}"/>'
                '</Engine></Service></Server>',
                encoding="utf-8",
            )
            self.assertEqual(verdict(), "MANUAL")
            (custom / "docs.war").write_bytes(b"fixture archive")
            self.assertEqual(verdict(), "VULNERABLE")

            descriptor.write_text(
                '<Server><Service><Engine name="Catalina"><Host name="localhost" />'
                '</Engine></Service></Server>',
                encoding="utf-8",
            )
            documents = home / "webapps.dist/docs"
            documents.mkdir()
            (documents / "index.html").write_text("vendor documentation", encoding="utf-8")
            context = base / "conf/Catalina/localhost/docs.xml"
            context.parent.mkdir(parents=True)
            context.write_text(f'<Context docBase="{documents}" />', encoding="utf-8")
            self.assertEqual(verdict(), "VULNERABLE")
