import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Nginx/WEB07_check.sh")


class NginxDefaultFilesTests(unittest.TestCase):
    def test_discovered_alias_to_welcome_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = ROOT / SCRIPT
            welcome = root / "welcome page.html"
            welcome.write_text("<title>Welcome to nginx!</title><h1>Welcome to nginx!</h1>", encoding="utf-8")
            nginx = root / "nginx"
            nginx.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_CONFIG"\n', encoding="utf-8")
            nginx.chmod(0o755)
            for directive, expected in (("alias", "VULNERABLE"), ("root", "MANUAL")):
                with self.subTest(directive=directive):
                    result = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, "WS_RUNALL_MODE": "1",
                             "PATH": str(root) + os.pathsep + os.environ["PATH"],
                             "TEST_CONFIG": ('# configuration file /etc/nginx/nginx.conf:\n'
                                             f'location = /welcome {{ {directive} "{welcome}"; }}')},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)

    def test_default_welcome_page_and_reviewed_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            for filename in ("index.html", "index.nginx-debian.html"):
                index = root / filename
                for body, expected in (
                    ("<title>Welcome to nginx!</title><h1>Welcome to nginx!</h1>", "VULNERABLE"),
                    ("<title>Welcome to nginx!</title><h1>Welcome to our site!</h1>", "GOOD"),
                ):
                    with self.subTest(filename=filename, expected=expected):
                        index.write_text(body, encoding="utf-8")
                        result = subprocess.run(
                            ["bash", str(script), str(root)],
                            env={**os.environ, "WS_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True,
                        )
                        self.assertEqual(json.loads(result.stdout)["final_result"], expected)
                        index.unlink()
