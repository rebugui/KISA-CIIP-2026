import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Nginx/WEB11_check.sh")


class NginxServiceRootTests(unittest.TestCase):
    def test_discovers_inline_root_in_an_included_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            command = Path(temporary) / "nginx"
            command.write_text(
                "#!/bin/sh\ncat <<'EOF'\n"
                "# configuration file /etc/nginx/nginx.conf:\n"
                "http { include /tmp/site; }\n"
                "# configuration file /tmp/site:\n"
                "server { root\n /; }\nEOF\n"
            )
            command.chmod(0o755)
            result = subprocess.run(
                ["bash", str(ROOT / SCRIPT)],
                env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_NGINX_CONFIG": "",
                     "PATH": f"{temporary}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True, text=True, check=True, timeout=10,
            )
            self.assertEqual(json.loads(result.stdout)["final_result"], "VULNERABLE")

    def test_compares_reviewed_document_roots(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            allowed = root / "allowed"
            allowed.mkdir()
            other = root / "other"
            other.mkdir()
            approved = root / "approved"
            approved.write_text(str(allowed) + "\n")
            alias = root / "alias"
            alias.symlink_to(allowed, target_is_directory=True)
            for path, expected in (
                (allowed, "GOOD"),
                (alias, "GOOD"),
                (other, "VULNERABLE"),
                (root / "missing", "MANUAL"),
            ):
                with self.subTest(expected=expected):
                    result = subprocess.run(
                        ["bash", str(script), str(path)],
                        env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_NGINX_APPROVED_ROOTS": str(approved)},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(result.stdout)["final_result"], expected)
