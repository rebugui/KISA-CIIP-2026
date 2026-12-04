import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB25_check.sh"


class TomcatVersionTests(unittest.TestCase):
    def test_reports_only_version_from_selected_installation(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "Tomcat installation"
            program = home / "bin/catalina.sh"
            program.parent.mkdir(parents=True)
            program.write_text(
                '#!/bin/sh\n[ "$1" = version ] || exit 3\n'
                "printf '%s\\n' 'Server number: 10.1.62.0' 'JVM Vendor: fixture-private'\n",
                encoding="utf-8",
            )
            program.chmod(0o755)

            def check(selected_home):
                output = subprocess.check_output(
                    ["bash", SCRIPT], cwd=directory,
                    env={**os.environ, "CATALINA_HOME": str(selected_home), "WS_RUNALL_MODE": "1"},
                    timeout=15,
                )
                self.assertNotIn(b"fixture-private", output)
                report = json.loads(output)
                self.assertEqual(report["final_result"], "MANUAL")
                return report["command_result"]

            self.assertEqual(check(home), "설치본 버전 10.1.62.0")
            self.assertEqual(check(home / "missing"), "")
            program.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            self.assertEqual(check(home), "")
