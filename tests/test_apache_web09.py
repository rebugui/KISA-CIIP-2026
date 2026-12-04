import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Apache/WEB09_check.sh")


class ApacheWorkerPrivilegeTests(unittest.TestCase):
    def test_process_relationship_and_uid(self):
        self.assert_processes("Apache", "httpd")

    def test_nginx_process_relationship_and_uid(self):
        self.assert_processes("Nginx", "nginx")
        self.assert_processes("Nginx", "nginx", approved="44", expected_normal="MANUAL")

    def assert_processes(self, platform, process_name, approved="33", expected_normal="GOOD"):
        for rows, verdict in (
            ("11 10 33 httpd\n10 1 0 httpd\n", expected_normal),
            ("10 1 0 apache2\n11 10 0 apache2\n", "VULNERABLE"),
            ("10 1 0 httpd\n", "MANUAL"),
            ("11 10 33 unrelated-httpd\n10 1 0 httpd\n", "MANUAL"),
        ):
            with self.subTest(rows=rows), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("03.웹서버") / platform / SCRIPT.name
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                ps = root / "ps"
                ps.write_text('#!/bin/sh\nprintf "%s" "$TEST_PROCESSES"\n')
                ps.chmod(0o755)
                proc = subprocess.run(
                    ["bash", str(script)],
                    env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                         "WS_RUNALL_MODE": "1", f"CIIP_{platform.upper()}_WORKER_UID": approved,
                         "TEST_PROCESSES": rows.replace("httpd", process_name).replace("apache2", process_name)},
                    capture_output=True, check=True, text=True, timeout=10,
                )
                record = json.loads(proc.stdout)
                self.assertEqual(record["item_id"], "WEB-09")
                self.assertEqual(record["final_result"], verdict)
