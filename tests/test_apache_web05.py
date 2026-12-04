import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB05_check.sh"


class ApacheCgiTests(unittest.TestCase):
    def test_module_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            apachectl = Path(directory) / "apache2ctl"
            apachectl.write_text('#!/bin/sh\nprintf "%s\\n" "$MODULE_INVENTORY"\n', encoding="utf-8")
            apachectl.chmod(0o755)
            for module, expected in (
                ("alias_module (shared)", "GOOD"),
                ("cgi_module (static)", "MANUAL"),
                ("cgid_module (shared)", "MANUAL"),
                ("proxy_fcgi_module (shared)", "MANUAL"),
                ("unavailable", "MANUAL"),
            ):
                with self.subTest(module=module):
                    inventory = f"Loaded Modules:\n core_module (static)\n {module}"
                    env = {
                        **os.environ,
                        "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                        "CIIP_APACHE_CONFIG": "",
                        "MODULE_INVENTORY": inventory if module != "unavailable" else "",
                        "WS_RUNALL_MODE": "1",
                    }
                    output = subprocess.check_output(["bash", SCRIPT], env=env, timeout=15)
                    self.assertEqual(json.loads(output)["final_result"], expected)
