import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB19_check.sh"


class TomcatSsiTests(unittest.TestCase):
    def test_detects_mapped_ssi_filter_and_handles_unknown_scope(self):
        declaration = (
            "<filter><filter-name>fixture</filter-name>"
            "<filter-class>org.apache.catalina.ssi.SSIFilter</filter-class></filter>"
        )
        mapping = (
            "<filter-mapping><filter-name>fixture</filter-name>"
            "<servlet-name>default</servlet-name></filter-mapping>"
        )
        cases = (
            ("mapped filter", declaration + mapping, "complete", "VULNERABLE"),
            ("unmapped filter", declaration, "complete", "MANUAL"),
            ("comment", "<!--" + declaration + mapping + "-->", "complete", "GOOD"),
            ("partial scope", "", "", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            descriptor = Path(directory) / "web.xml"
            for label, content, scope, expected in cases:
                with self.subTest(label=label):
                    descriptor.write_text(
                        '<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">'
                        + content + "</web-app>",
                        encoding="utf-8",
                    )
                    output = subprocess.check_output(
                        ["bash", SCRIPT, descriptor], cwd=directory,
                        env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_TOMCAT_SSI_SCOPE": scope},
                        timeout=15,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)
