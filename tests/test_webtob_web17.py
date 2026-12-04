import importlib.util
import os
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/WebtoB/WEB17_check.sh"


class WebtoBVirtualDirectoryTests(unittest.TestCase):
    def test_incomplete_http_scope_requires_review(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob.json"
            config.write_text('{"server":{"http":{"http_servers":[{"name":"main","vhosts":[{}]}]}}}')
            output = subprocess.check_output(
                ["bash", SCRIPT, config], env={**os.environ, "WS_RUNALL_MODE": "1"}, text=True,
            )
            self.assertEqual(json.loads(output)["final_result"], "MANUAL")

    def test_alias_approval(self):
        self.check_alias_approval("http.m", '*NODE\nn\n*ALIAS\na URI="/images/", RealPath="/srv/images/"\n')

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_yaml_alias_approval(self):
        self.check_alias_approval(
            "webtob-config.yaml",
            "server:\n  http:\n    http_servers:\n      - name: example\n"
            "        common_config: {alias: [a]}\n"
            "alias:\n  alias_list:\n    - {name: a, url: /images/, real_path: /srv/images/}\n",
        )

    def check_alias_approval(self, filename, content):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / filename
            policy = root / "approved"
            config.write_text(content, encoding="utf-8")
            for approved, expected in (
                (None, "MANUAL"),
                ("", "VULNERABLE"),
                ("a\t/images/\t/srv/images/\n", "GOOD"),
                ("a\t/images/\t/srv/other/\n", "VULNERABLE"),
            ):
                with self.subTest(approved=approved):
                    if approved is not None:
                        policy.write_text(approved)
                    output = subprocess.check_output(
                        ["bash", SCRIPT, config],
                        env={**os.environ, "WS_RUNALL_MODE": "1",
                             "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                             "CIIP_WEBTOB_APPROVED_ALIASES": str(policy) if approved is not None else ""},
                        text=True,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)
