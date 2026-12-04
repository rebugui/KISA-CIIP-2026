import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_proxy_routes.py"


class VendorProxyTests(unittest.TestCase):
    def test_tomcat_connector_requires_review(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "server.xml"
            config.write_text('<Server><Service><Connector proxyName="fixture.local" proxyPort="8443" />'
                              '</Service></Server>')
            for review, verdict in (("", "MANUAL"), ("APPROVED", "GOOD"), ("UNAPPROVED", "VULNERABLE")):
                with self.subTest(review=review):
                    output = subprocess.check_output(
                        [sys.executable, CHECK, "Tomcat", "", config],
                        env={**os.environ, "CIIP_TOMCAT_PROXY_REVIEW": review}, text=True,
                    )
                    self.assertEqual(output.split(), [verdict, "1", "1", "0", "0"])

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_webtob_yaml_proxy_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.yaml"
            policy = Path(directory) / "approved"
            config.write_text(
                "server: {http: {http_servers: [{name: main}]}}\n"
                "destination:\n  reverse_proxy:\n    reverse_proxy_group:\n"
                "      - name: backend\n        reverse_proxy_server:\n"
                "          - {name: server1, address: '127.0.0.1:8080'}\n"
                "service:\n  uri:\n    - name: example\n      match: {target: /service/}\n"
                "      destination: {type: REVERSE_PROXY, target: backend}\n",
                encoding="utf-8",
            )
            policy.write_text("example|/service/|127.0.0.1:8080\n", encoding="utf-8")
            for approval, verdict in ((policy, "GOOD"), ("", "MANUAL")):
                with self.subTest(verdict=verdict):
                    output = subprocess.check_output(
                        [sys.executable, CHECK, "WebtoB", approval, config], text=True,
                    )
                    self.assertEqual(output.split(), [verdict, "1", "1", "0", "0"])
            policy.write_text("", encoding="utf-8")
            output = subprocess.check_output([sys.executable, CHECK, "WebtoB", policy, config], text=True)
            self.assertEqual(output.split(), ["VULNERABLE", "1", "1", "1", "0"])

    def test_proxy_evidence(self):
        route = '*NODE\nn\n*REVERSE_PROXY\np PathPrefix="/route/",ServerAddress="127.0.0.1:8080"'
        json_route = json.dumps({
            "server": {"http": {"http_servers": [{}]}},
            "destination": {"reverse_proxy": {"reverse_proxy_group": [
                {"name": "group", "reverse_proxy_server": [{"address": "127.0.0.1:8080"}]}
            ]}},
            "service": {"uri": [{"name": "p", "match": {"target": "/route/"},
                                 "destination": {"type": "REVERSE_PROXY", "target": "group"}}]},
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "config"
            policy = root / "approved"
            for product, text, approved, expected in (
                ("WebtoB", "*NODE\nn\n# *REVERSE_PROXY", "", "GOOD"),
                ("WebtoB", route, "", "VULNERABLE"),
                ("WebtoB", route, "p|/route/|127.0.0.1:8080\n", "GOOD"),
                ("WebtoB", route, "p|/route/|127.0.0.1:8081\n", "VULNERABLE"),
                ("WebtoB", json_route, "p|/route/|127.0.0.1:8080\n", "GOOD"),
                ("WebtoB", json_route, "p|/route/|127.0.0.1:8081\n", "VULNERABLE"),
                ("WebtoB", "*NODE\nn\n*INCLUDE other.m", "", "MANUAL"),
                ("JEUS", "<web-app/>", "", "MANUAL"),
                ("JEUS", "<web-app><servlet><servlet-name>proxy</servlet-name><servlet-class>"
                 "example.ProxyServlet</servlet-class></servlet><servlet-mapping><servlet-name>proxy</servlet-name>"
                 "<url-pattern>/api/*</url-pattern></servlet-mapping></web-app>", "", "MANUAL"),
            ):
                with self.subTest(product=product, expected=expected):
                    config.write_text(text)
                    policy.write_text(approved)
                    output = subprocess.check_output([sys.executable, CHECK, product, policy, config], text=True)
                    self.assertEqual(output.split()[0], expected)
