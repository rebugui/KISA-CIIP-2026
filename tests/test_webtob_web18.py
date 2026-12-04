import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "webtob_dav_methods.py"


class WebtoBDavTests(unittest.TestCase):
    def test_structured_access_policy_inheritance(self):
        default = "#default_server_access"
        base = {
            "node": {"name": "test"},
            "destination": {},
            "service": {},
            "server": {"http": {"http_servers": [
                {"name": "main", "vhosts": [{"name": "site", "host_name": ["site.example"]}]},
            ]}},
        }
        for policy_name, policy, scope, expected in (
            (None, None, None, "GOOD"),
            (default, {"method_whitelist": ["GET", "PROPFIND"]}, None, "VULNERABLE"),
            ("dav", {"method_whitelist": ["GET", "MKCOL"]}, "vhost", "VULNERABLE"),
            ("unused", {"method_whitelist": ["GET", "PROPFIND"]}, None, "GOOD"),
            ("limited", {"method_whitelist": ["GET", "PUT"]}, "server", "MANUAL"),
            ("limited", {"method_blacklist": ["LOCK"]}, "server", "VULNERABLE"),
            ("limited", {"method_blacklist": [
                "PUT", "DELETE", "PROPFIND", "PROPPATCH", "COPY", "MOVE", "MKCOL", "LOCK", "UNLOCK",
            ]}, "server", "GOOD"),
            ("limited", {"method_whitelist": ["GET"], "method_blacklist": ["PROPFIND"]}, "server", "MANUAL"),
            ("unknown", None, "server", "MANUAL"),
            ("restricted", {"method_whitelist": ["GET", "HEAD"]}, "service", "GOOD"),
            ("restricted", {"method_whitelist": ["GET", "HEAD"]}, "directory", "GOOD"),
            ("restricted", {"method_whitelist": ["GET", "HEAD"]}, "mixed-directory", "MANUAL"),
            ("missing", None, "directory", "MANUAL"),
            ("dav", {"method_whitelist": ["PROPFIND"]}, "service", "MANUAL"),
            ("dav", {"method_whitelist": ["PROPFIND"]}, "directory", "MANUAL"),
        ):
            with self.subTest(policy=policy, scope=scope), tempfile.TemporaryDirectory() as directory:
                config = copy.deepcopy(base)
                if policy is not None:
                    config["access"] = {"access_list": [
                        {"name": policy_name, "policy": "method_only", **policy},
                    ]}
                server = config["server"]["http"]["http_servers"][0]
                if scope == "vhost":
                    server["vhosts"][0]["common_config"] = {"access": policy_name}
                elif scope == "server":
                    server["common_config"] = {"access": policy_name}
                elif scope == "service":
                    config["service"] = {"uri": [{
                        "name": "path", "match": {"target": "/docs/"},
                        "destination": {"type": "HTMLS", "target": "#default_htmls"},
                        "access": policy_name,
                    }]}
                elif scope in {"directory", "mixed-directory"}:
                    config["directory"] = {"directory_list": [{
                        "name": "dir", "path": {"target": "/docs/"}, "access": policy_name,
                    }]}
                    if scope == "mixed-directory":
                        config["access"]["access_list"].append({
                            "name": default, "policy": "method_only", "method_whitelist": ["GET", "PROPFIND"],
                        })
                config_path = Path(directory) / "webtob-config.json"
                config_path.write_text(json.dumps(config), encoding="utf-8")
                result = subprocess.check_output([sys.executable, CHECK, config_path], text=True)
                verdict, disabled, enabled, unknown = result.split()
                self.assertEqual(verdict, expected)
                if scope in {"service", "directory"} and expected == "GOOD":
                    self.assertEqual((disabled, enabled, unknown), ("3", "0", "0"))

    def test_yaml_file_is_not_classified_using_legacy_method_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.yaml"
            for content in ("*NODE n\n", "server: {http: {http_servers: [{name: main}]}}\n"):
                with self.subTest(content=content):
                    config.write_text(content, encoding="utf-8")
                    result = subprocess.check_output([sys.executable, CHECK, config], text=True)
                    self.assertEqual(result.split(), ["MANUAL", "0", "0", "1"])

    def test_legacy_node_and_virtual_host_methods(self):
        for text, expected in (
            ("*NODE\nn\n", "GOOD"),
            ("*NODE\nn\n*VHOST\n", "MANUAL"),
            ('*NODE\nn Method="GET, POST, -PROPFIND"\n', "GOOD"),
            ('*NODE\nn\n*VHOST\nh Method="GET,PROPFIND"\n', "VULNERABLE"),
            ('*NODE\nn Method="GET,PUT,DELETE"\n', "MANUAL"),
            ('*NODE\nn Method="-PROPFIND,-PROPPATCH,-COPY,-MOVE,-MKCOL,-LOCK,-UNLOCK"\n', "MANUAL"),
            ('*NODE\nn Method="-PROPFIND,-PROPPATCH,-COPY,-MOVE,-MKCOL,-LOCK,-UNLOCK,-PUT,-DELETE"\n', "MANUAL"),
            ('*NODE\nn\n*VHOST\nh Method="-PROPFIND,-PROPPATCH,-COPY,-MOVE,-MKCOL,-LOCK,-UNLOCK"\n',
             "MANUAL"),
            ('*NODE\nn Method="GET,PROPFIND,-PROPFIND"\n', "MANUAL"),
            ('*NODE\nn\n*INCLUDE "other.m"\n', "MANUAL"),
            ('*NODE\nn Method="GET,PROPFNID"\n', "MANUAL"),
            ('*NODE\nn Method="GET,PROPFIND"\n*URI\nu Uri="/docs/", AccessName=read_only\n'
             '*ACCESS\nread_only Method="GET,HEAD"\n', "MANUAL"),
            ('*NODE\nn\n*DIRECTORY\nd Directory="/docs/", AccessName=missing\n', "MANUAL"),
            ('*NODE\nn\n*EXT\ne Mimetype="text/html", AccessName=read_only\n*ACCESS\nread_only Method="GET,HEAD"\n', "GOOD"),
            ('*NODE\nn\n*URI\nu AccessName=filter\n*ACCESS\nfilter MethodExcept="POST"\n', "MANUAL"),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "http.m"
                config.write_text(text)
                output = subprocess.check_output([sys.executable, CHECK, config], text=True)
                self.assertEqual(output.split()[0], expected)

    def test_legacy_reverse_proxy_access_references(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "http.m"
            for section, member in (
                ("REVERSE_PROXY", ', ServerAddress="127.0.0.1:8080"'),
                ("REVERSE_PROXY_GROUP", ""),
            ):
                for node, policy, expected in (
                    ("GET", '*ACCESS\nacl Method="GET,HEAD"\n', "GOOD"),
                    ("GET", "", "MANUAL"),
                    ("GET,PROPFIND", '*ACCESS\nacl Method="GET,HEAD"\n', "MANUAL"),
                    ("GET", '*ACCESS\nacl MethodExcept="POST"\n', "MANUAL"),
                ):
                    with self.subTest(section=section, node=node, policy=policy):
                        config.write_text(
                            f'*NODE\nn Method="{node}"\n*{section}\n'
                            f'p PathPrefix="/app/", ServerPathPrefix="/"{member}, AccessName=acl\n'
                            + policy, encoding="utf-8",
                        )
                        output = subprocess.check_output([sys.executable, CHECK, config], text=True)
                        self.assertEqual(output.split()[0], expected)

    def test_invalid_access_values_preserve_other_listener_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "webtob-config.json"
            for malformed, expected in ((True, "VULNERABLE 0 1 1"), (False, "MANUAL 1 0 1")):
                with self.subTest(confirmed_dav=malformed):
                    config = {
                        "node": {"name": "test"},
                        "destination": {},
                        "service": {},
                        "server": {"http": {"http_servers": [
                            {"name": "broken", "common_config": {"access": "broken" if malformed else []}},
                            {"name": "confirmed", "common_config": {
                                "access": "dav" if malformed else "#default_server_access",
                            }},
                        ]}},
                        "access": {"access_list": [
                            {"name": "broken", "policy": "method_only", "method_whitelist": [["GET"]]},
                            {"name": "dav", "policy": "method_only", "method_whitelist": ["PROPFIND"]},
                        ]},
                    }
                    path.write_text(json.dumps(config), encoding="utf-8")
                    output = subprocess.check_output([sys.executable, CHECK, path], text=True)
                    self.assertEqual(output.strip(), expected)

    def test_invalid_listener_names_preserve_other_listener_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "webtob-config.json"
            enabled = {"name": "confirmed", "common_config": {"access": "dav"}}
            duplicate = {"name": "duplicate", "common_config": {"access": "dav"}}
            for listeners, expected in (
                ([{}, enabled], "VULNERABLE 0 1 1"),
                ([enabled, {"name": []}], "VULNERABLE 0 1 1"),
                ([duplicate, enabled, duplicate], "VULNERABLE 0 1 2"),
                ([duplicate, {"name": "confirmed"}, duplicate], "MANUAL 1 0 2"),
            ):
                with self.subTest(listeners=listeners):
                    config = {
                        "node": {"name": "test"}, "destination": {}, "service": {},
                        "server": {"http": {"http_servers": listeners}},
                        "access": {"access_list": [
                            {"name": "dav", "policy": "method_only", "method_whitelist": ["PROPFIND"]},
                        ]},
                    }
                    path.write_text(json.dumps(config), encoding="utf-8")
                    output = subprocess.check_output([sys.executable, CHECK, path], text=True)
                    self.assertEqual(output.strip(), expected)

    def test_ambiguous_virtual_host_addresses_require_review(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "webtob-config.json"
            for addresses, expected in (
                (["other.example"], "VULNERABLE 2 1 0"),
                (["SITE.EXAMPLE"], "MANUAL 0 0 1"),
                ([], "MANUAL 0 0 1"),
            ):
                with self.subTest(addresses=addresses):
                    config = {
                        "node": {"name": "test"}, "destination": {}, "service": {},
                        "server": {"http": {"http_servers": [{"name": "main", "vhosts": [
                            {"name": "one", "host_name": ["site.example"]},
                            {"name": "two", "host_name": addresses, "common_config": {"access": "dav"}},
                        ]}]}},
                        "access": {"access_list": [
                            {"name": "dav", "policy": "method_only", "method_whitelist": ["PROPFIND"]},
                        ]},
                    }
                    path.write_text(json.dumps(config), encoding="utf-8")
                    output = subprocess.check_output([sys.executable, CHECK, path], text=True)
                    self.assertEqual(output.strip(), expected)
