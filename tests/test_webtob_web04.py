import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/WebtoB/WEB04_check.sh")


class WebtobDirectoryIndexingTests(unittest.TestCase):
    def test_json_suffix_requires_json_content(self):
        for suffix in (".json", ".JSON"):
            self.check_configurations((
                ('*NODE app\nOptions="-Indexes"\n', "MANUAL"),
                ('*NODE app\nOptions="+Indexes"\n', "MANUAL"),
                ('{"server":{"http":{"http_servers":[{"name":"example"}]}}}', "GOOD"),
            ), "webtob-config" + suffix)

    def test_legacy_and_json_configuration(self):
        self.check_configurations((
            ('*NODE app\nOptions = "-Indexes"\n', "GOOD"),
            ('*NODE app\nOptions="-Indexes"\napp\nOptions="-Indexes"\n', "MANUAL"),
            ('*NODE app\nOptions="-Indexes"\n*NODE app\nOptions="+Indexes"\n', "MANUAL"),
            ('*NODE app\nOptions="-Indexes"\nother\nOptions="-Indexes"\n', "GOOD"),
            ('*NODE app\n# Options = "+INDEX"\n*DIRINDEX other\nOptions="Fancy"\n', "GOOD"),
            ('*NODE app\nOptions = "-Indexes"\n*VHOST host Options = "HTML, +INDEX"\n', "VULNERABLE"),
            ('*NODE app Options = "INDEX,-INDEX"\n', "MANUAL"),
            ('*NODE app Options="ALL"\n', "VULNERABLE"),
            ('*NODE app\n*VHOST site Options="+ALL"\n', "VULNERABLE"),
            ('*NODE app Options="ALL,-INDEX"\n', "MANUAL"),
            ('*NODE app Options="-ALL,INDEX"\n', "MANUAL"),
            ('*NODE app Options = "${DYNAMIC}"\n', "MANUAL"),
            ('# truncated snapshot\n*NODE\n', "MANUAL"),
            ('*NODE\n*VHOST site\n', "MANUAL"),
            ('*NODE app\nOptions="-Indexes"\n*VHOST\n', "MANUAL"),
            ('*NODE app\n*VHOST\nOptions="-Indexes"\n', "MANUAL"),
            ('server:\n  http:\n    http_servers: []\n', "MANUAL"),
            ('node:\n  note: |\n    *NODE app\n    Options = "-Indexes"\n', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example"}]}}}', "GOOD"),
            ('{"server":{"http":{"http_servers":[{"name":"NaN"}]}}}', "GOOD"),
            ('{"server":{"http":{"http_servers":[{"name":"example","port":NaN}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example","port":Infinity}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example","port":-Infinity}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example","port":1e999}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example"},{"name":"example"}]}}}', "MANUAL"),
            ('{"server":{"http":{"common_config":{"enable_directory_index":true},'
             '"http_servers":[{"name":"example","common_config":{"enable_directory_index":false}}]}}}', "GOOD"),
            ('{"server":{"http":{"http_servers":[{"name":"example","vhosts":['
             '{"name":"site","host_name":["site.example"],"common_config":{"enable_directory_index":true}}]}]}}}', "VULNERABLE"),
            ('{"server":{"http":{"http_servers":[{"name":"example","vhosts":[{"name":"site"}]}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example","vhosts":['
             '{"name":"first","host_name":["site.example"]},'
             '{"name":"second","host_name":["SITE.EXAMPLE"]}]}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"example","common_config":'
             '{"enable_directory_index":"false"}}]}}}', "MANUAL"),
        ))

    def test_duplicate_legacy_node_options_require_review(self):
        self.check_configurations((
            ('*NODE app Options="-Indexes", Options="-Indexes"\n', "MANUAL"),
            ('*NODE app Options="+Indexes", Options="-Indexes"\n', "MANUAL"),
            ('*NODE app Options="-Indexes"\nother Options="+Indexes"\n', "VULNERABLE"),
        ))

    def test_listing_evidence_survives_an_independent_listener_error(self):
        broken = {"name": "broken", "vhosts": [{"name": "missing-address"}]}
        for enabled, expected in ((True, "VULNERABLE"), (False, "MANUAL")):
            confirmed = {"name": "other", "common_config": {"enable_directory_index": enabled}}
            self.check_configurations(tuple(
                (json.dumps({"server": {"http": {"http_servers": servers}}}), expected)
                for servers in (
                    [broken, confirmed], [confirmed, broken],
                    [{}, confirmed], [confirmed, {"name": []}],
                    [broken, confirmed, {"name": "broken"}],
                )
            ), "webtob-config.json")

    def test_listing_evidence_survives_an_invalid_virtual_host_setting(self):
        broken = {"name": "broken", "host_name": ["broken.example"],
                  "common_config": {"enable_directory_index": "false"}}
        confirmed = {"name": "confirmed", "host_name": ["confirmed.example"],
                     "common_config": {"enable_directory_index": True}}
        cases = (
            ({"name": "http1", "vhosts": [broken, confirmed]}, "VULNERABLE"),
            ({"name": "http1", "vhosts": [confirmed, broken]}, "VULNERABLE"),
            ({"name": "http1", "vhosts": [broken],
              "common_config": {"enable_directory_index": True}}, "VULNERABLE"),
            ({"name": "http1", "vhosts": [broken]}, "MANUAL"),
        )
        self.check_configurations(tuple(
            (json.dumps({"server": {"http": {"http_servers": [server]}}}), expected)
            for server, expected in cases
        ), "webtob-config.json")

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_yaml_configuration(self):
        prefix = "server:\n  http:\n    http_servers:\n      - name: example\n"
        self.check_configurations((
            (prefix, "GOOD"),
            (prefix + "        common_config: {enable_directory_index: true}\n", "VULNERABLE"),
            (prefix + "        common_config: {enable_directory_index: false}\n", "GOOD"),
            (prefix + '        common_config: {enable_directory_index: "false"}\n', "MANUAL"),
            (prefix + "        common_config: {enable_directory_index: off}\n", "MANUAL"),
            (prefix + "        port: .nan\n", "MANUAL"),
            (prefix + "        port: .inf\n", "MANUAL"),
            (prefix + '        note: ".nan"\n', "GOOD"),
            (prefix + "        common_config: {enable_directory_index: true, enable_directory_index: false}\n", "MANUAL"),
            (prefix + "        common_config: &settings {enable_directory_index: false}\n"
             "      - name: second\n        common_config: *settings\n", "MANUAL"),
            (prefix + "---\nserver: {}\n", "MANUAL"),
        ), "webtob-config.yaml")

    def check_configurations(self, cases, filename="webtob configuration"):
        for content, expected in cases:
            with self.subTest(content=content, expected=expected), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                script = root / SCRIPT
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / SCRIPT, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                config = root / filename
                config.write_text(content, encoding="utf-8")
                output = subprocess.run(
                    ["bash", str(script), str(config)],
                    env={**os.environ, "WS_RUNALL_MODE": "1",
                         "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}"},
                    capture_output=True, text=True, timeout=10, check=True,
                ).stdout
                record = json.loads(output)
                self.assertEqual(record["item_id"], "WEB-04")
                self.assertEqual(record["final_result"], expected)
