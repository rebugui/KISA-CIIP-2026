import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_service_paths.py"


class VendorServicePathTests(unittest.TestCase):
    def test_effective_document_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("docs", "service", "unexpected"):
                (root / name).mkdir()
            (root / "alias").symlink_to(root / "docs", target_is_directory=True)
            config = root / "server"
            args = ["--install-root", root, "--approved-root", root / "service", config]
            cases = (
                ('*NODE\nn DOCROOT="service"', "GOOD"),
                ('*NODE\nn DOCROOT="docs"', "VULNERABLE"),
                ('*NODE\nn PORT="8080"', "VULNERABLE"),
                ('*NODE\nn PORT="8080"\n*VHOST\nh DOCROOT="service"', "VULNERABLE"),
                ('*NODE\nn DOCROOT="/srv/%p"', "MANUAL"),
                ('*NODE\nn DOCROOT="alias"', "VULNERABLE"),
                ('*NODE\nn DOCROOT="service"\n*VHOST\nh DOCROOT="unexpected"', "VULNERABLE"),
                ('*NODE\nn DOCROOT="service"\n*INCLUDE "other.m"', "MANUAL"),
                ('{"server":{"http":{"common_config":{"doc_root":"service"},"http_servers":[{"name":"main"}]}}}', "GOOD"),
                ('{"server":{"http":{"http_servers":[{"name":"main"}]}}}', "VULNERABLE"),
                ('{"server":{"http":{"http_servers":[{"name":"main","common_config":{"doc_root":"service"}}]}}}', "GOOD"),
                ('{"server":{"http":{"common_config":{"doc_root":"service"},"http_servers":'
                 '[{"name":"main","vhosts":[{"name":"site","host_name":["site.invalid"],'
                 '"common_config":{"doc_root":"docs"}}]}]}}}', "VULNERABLE"),
                ('{"server":{"http":{"common_config":{"doc_root":null},"http_servers":[{"name":"main"}]}}}', "MANUAL"),
            )
            for setting, expected in cases:
                with self.subTest(setting=setting):
                    config.write_text(setting)
                    result = subprocess.check_output([sys.executable, CHECK, *args], text=True)
                    self.assertEqual(result.split()[0], expected)

    def test_structured_virtual_host_scope(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            (root / "service").mkdir()
            config = root / "webtob.json"
            args = ["--install-root", root, "--approved-root", root / "service", config]
            wrong_root = {"name": "site", "common_config": {"doc_root": "docs"}}
            valid_host = {**wrong_root, "host_name": ["site.invalid"]}
            listener = {"name": "main", "common_config": {"doc_root": "service"}}
            malformed = {**listener, "vhosts": [wrong_root]}
            independent = {"name": "independent"}
            duplicate = {"name": "main", "common_config": {"doc_root": "docs"}}
            for servers, expected in (
                ([{**listener, "vhosts": [valid_host]}], "VULNERABLE"),
                ([malformed], "MANUAL"),
                ([{**listener, "vhosts": [valid_host, {
                    "name": "duplicate", "host_name": ["SITE.INVALID"],
                }]}], "MANUAL"),
                ([{}, listener], "MANUAL"),
                ([malformed, independent], "VULNERABLE"),
                ([independent, malformed], "VULNERABLE"),
                ([{}, independent], "VULNERABLE"),
                ([independent, {"name": []}], "VULNERABLE"),
                ([listener, duplicate], "MANUAL"),
                ([listener, independent, duplicate], "VULNERABLE"),
            ):
                with self.subTest(servers=servers):
                    config.write_text(json.dumps({"server": {"http": {"http_servers": servers}}}))
                    result = subprocess.check_output([sys.executable, CHECK, *args], text=True)
                    self.assertEqual(result.split()[0], expected)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_webtob_yaml_document_root(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("service", "docs"):
                (root / name).mkdir()
            config = root / "webtob-config.yaml"
            for doc_root, expected in (("service", "GOOD"), ("docs", "VULNERABLE"), ("null", "MANUAL")):
                with self.subTest(doc_root=doc_root):
                    config.write_text(
                        "server:\n  http:\n    http_servers:\n      - name: example\n"
                        f"        common_config: {{doc_root: {doc_root}}}\n",
                        encoding="utf-8",
                    )
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "--install-root", root,
                         "--approved-root", root / "service", config], text=True,
                    )
                    self.assertEqual(result.split()[0], expected)

    def test_webtob_install_environment_and_explicit_override(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "docs").mkdir()
            config = root / "webtob.json"
            config.write_text('{"server":{"http":{"http_servers":[{"name":"main"}]}}}')
            keys = ("WEBTOB_HOME", "WEBTOB6_HOME_PATH", "WEBTOBDIR")
            env = {key: value for key, value in os.environ.items() if key not in keys}

            for name in keys:
                with self.subTest(name=name):
                    result = subprocess.check_output(
                        [sys.executable, CHECK, config], text=True, env={**env, name: str(root)}
                    )
                    self.assertEqual(result.split()[0], "VULNERABLE")

            conflict = {**env, "WEBTOB_HOME": str(root), "WEBTOBDIR": str(root / "old")}
            automatic = subprocess.check_output([sys.executable, CHECK, config], text=True, env=conflict)
            explicit = subprocess.check_output(
                [sys.executable, CHECK, "--install-root", root, config], text=True, env=conflict
            )
            self.assertEqual(automatic.split()[0], "MANUAL")
            self.assertEqual(explicit.split()[0], "VULNERABLE")

    def test_jeus_uses_embedded_installation_for_relative_document_roots(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            embedded = root / "webserver"
            (embedded / "docs").mkdir(parents=True)
            (embedded / "service").mkdir()
            config = root / "ws_engine.m"
            config.write_text('*NODE example DOCROOT="service"\n', encoding="utf-8")
            environment = {
                key: value for key, value in os.environ.items() if key not in {"JEUS_WSDIR", "JEUS_HOME"}
            }
            environment.update({"JEUS_HOME": str(root), "WEBTOBDIR": str(root / "unrelated")})
            command = [sys.executable, CHECK, "--product", "JEUS",
                       "--approved-root", embedded / "service", config]
            for content, expected in (
                ('*NODE example DOCROOT="service"', "GOOD"),
                ('*NODE example DOCROOT="docs"', "VULNERABLE"),
                ('*NODE example PORT="8080"', "MANUAL"),
            ):
                with self.subTest(content=content):
                    config.write_text(content, encoding="utf-8")
                    result = subprocess.check_output(command, env=environment, text=True, timeout=10)
                    self.assertEqual(result.split()[0], expected)
