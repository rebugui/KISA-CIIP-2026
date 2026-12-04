import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_transfer_limits.py"


class VendorTransferLimitTests(unittest.TestCase):
    def test_transfer_limits(self):
        explicit = '<web-app><servlet><multipart-config><max-file-size>512</max-file-size></multipart-config></servlet></web-app>'
        cases = (
            ("JEUS", explicit, "UNKNOWN", "MANUAL"),
            ("JEUS", explicit, "LIMITED", "GOOD"),
            ("JEUS", explicit.replace(">512<", ">-1<"), "LIMITED", "VULNERABLE"),
            ("JEUS", "<web-app/>", "LIMITED", "MANUAL"),
            ("Tomcat", explicit, "LIMITED", "GOOD"),
            ("Tomcat", explicit.replace("max-file-size", "max-request-size"), "DISABLED", "MANUAL"),
            ("Tomcat", explicit.replace(">512<", ">-1<"), "LIMITED", "VULNERABLE"),
            ("WebtoB", '{"node":{"name":"main","limit_request_body_size":512}}', "DISABLED", "GOOD"),
            ("WebtoB", '{"node":{"limit_request_body_size":512}}', "DISABLED", "MANUAL"),
            ("WebtoB", '{"node":{"limit_request_body_size":0}}', "DISABLED", "MANUAL"),
            ("WebtoB", '{"node":{"name":"   ","limit_request_body_size":512}}', "DISABLED", "MANUAL"),
            ("WebtoB", '{"node":{"name":12,"limit_request_body_size":512}}', "DISABLED", "MANUAL"),
            ("WebtoB", '{"node":{}}', "LIMITED", "MANUAL"),
            ("WebtoB", '{"node":{"name":"main"}}', "LIMITED", "VULNERABLE"),
            ("WebtoB", "*NODE\nn LimitRequestBody=512, MaxDechunkSize=512", "LIMITED", "GOOD"),
            ("WebtoB", "*NODE\nn LimitRequestBody=512", "LIMITED", "MANUAL"),
            ("WebtoB", '{"node":{"name":"main","limit_request_body_size":512}}', "UNLIMITED", "VULNERABLE"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config"
            for product, config, download, expected in cases:
                with self.subTest(product=product, config=config, download=download):
                    path.write_text(config)
                    value = subprocess.check_output([sys.executable, CHECK, product, download, path], text=True)
                    self.assertEqual(value.split()[0], expected)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_webtob_yaml_body_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.yaml"
            for name, value, expected in (
                ("  name: main\n", "512", "GOOD"), ("  name: main\n", "0", "VULNERABLE"),
                ("  name: main\n", '"512"', "MANUAL"), ("", "512", "MANUAL"),
            ):
                with self.subTest(name=name, value=value):
                    config.write_text(f"node:\n{name}  limit_request_body_size: {value}\n", encoding="utf-8")
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "WebtoB", "DISABLED", config], text=True,
                    )
                    self.assertEqual(result.split()[0], expected)

    def test_apache_reviewed_request_limits(self):
        for limits, download, expected in (
            (["1024"], "LIMITED", "GOOD"),
            (["0"], "LIMITED", "VULNERABLE"),
            (["1024"], "UNKNOWN", "MANUAL"),
            (["unknown"], "LIMITED", "MANUAL"),
        ):
            with self.subTest(limits=limits, download=download):
                result = subprocess.check_output(
                    [sys.executable, CHECK, "Apache", download, *limits], text=True,
                )
                self.assertEqual(result.split()[0], expected)
