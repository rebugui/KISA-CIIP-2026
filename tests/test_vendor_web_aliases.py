import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_aliases.py"


class VendorAliasTests(unittest.TestCase):
    def test_active_alias_configurations(self):
        cases = (
            ("JEUS", '<jeus-web-dd><!-- <aliasing/> --></jeus-web-dd>', "GOOD"),
            ("JEUS", '<jeus-web-dd><aliasing><alias><alias-name>/assets/</alias-name>'
             '<real-path>/srv/assets/</real-path></alias></aliasing></jeus-web-dd>', "VULNERABLE"),
            ("JEUS", '<jeus-web-dd><aliasing><alias/></aliasing></jeus-web-dd>', "MANUAL"),
            ("WebtoB", '*NODE\nserver\n# *ALIAS example\n', "GOOD"),
            ("WebtoB", '*NODE\nserver\n*ALIAS\nexample URI="/assets/", RealPath="/srv/assets/"\n', "VULNERABLE"),
            ("WebtoB", '*NODE\nserver\n*INCLUDE "other.m"\n', "MANUAL"),
            ("WebtoB", '{"server":{"http":{"http_servers":[{"name":"main"}]}}}', "GOOD"),
            ("WebtoB", '{"server":{"http":{"http_servers":[{}]}}}', "MANUAL"),
            ("WebtoB", '{"server":{"http":{"http_servers":[{"name":"main"},{"name":"main"}]}}}', "MANUAL"),
            ("WebtoB", '{"server":{"http":{"http_servers":[{"name":"main","vhosts":[{"name":"v"}]}]}}}', "MANUAL"),
            ("WebtoB", '{"server":{"http":{"common_config":{"alias":["missing"]},'
             '"http_servers":[{"name":"main"}]}}}', "MANUAL"),
            ("WebtoB", '{"server":{"http":{"common_config":{"alias":["a"]},'
             '"http_servers":[{"name":"main"}]}},"alias":'
             '{"alias_list":[{"name":"a","url":"/assets/","real_path":"/srv/assets/"}]}}', "VULNERABLE"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config"
            for product, config, expected in cases:
                with self.subTest(product=product, config=config):
                    path.write_text(config)
                    value = subprocess.check_output(
                        [sys.executable, CHECK, product, "--document-root", directory, path], text=True
                    )
                    self.assertEqual(value.split()[0], expected)

    def test_service_root_links_are_reported_without_traversal(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "web.xml"
            config.write_text("<jeus-web-dd/>")
            (root / "self").symlink_to(root, target_is_directory=True)
            proc = subprocess.run(
                [sys.executable, CHECK, "JEUS", "--document-root", root, config],
                text=True, capture_output=True, check=True, timeout=5,
            )
            self.assertEqual(proc.stdout.split(), ["MANUAL", "1", "0", "0", "1", "1", "0"])
