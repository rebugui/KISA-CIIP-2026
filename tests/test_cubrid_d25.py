import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("08.DBMS/CUBRID/D25_check.sh")


class CubridPatchEvidenceTests(unittest.TestCase):
    def test_version_evidence_requires_vendor_comparison(self):
        for output, exit_code, version in (
            ("CUBRID 11.4.7 (11.4.7.1995-f39ab8c)", 0, "11.4.7.1995-f39ab8c"),
            ("CUBRID 11.2 (11.2.9.0866-ef544a1) (64bit release build for Linux)", 0, "11.2.9.0866-ef544a1"),
            ("CUBRID 11.4.7 (11.4.7.1995-f39ab8c)", 1, ""),
            ("unexpected sensitive output", 0, ""),
            ("CUBRID 11.4.7 (11.4.7.1995-f39ab8c)\nCUBRID 11.4.7 (11.4.7.1996-f39ab8c)", 0, ""),
            ("CUBRID 11.4.7 (11.4.7.1995-f39ab8c)\nCUBRID 11.4.7 (11.4.7.1995-f39ab8c)",
             0, "11.4.7.1995-f39ab8c"),
        ):
            with self.subTest(output=output, exit_code=exit_code):
                with tempfile.TemporaryDirectory() as temporary:
                    workspace = Path(temporary)
                    script = workspace / SCRIPT
                    script.parent.mkdir(parents=True)
                    shutil.copy2(ROOT / SCRIPT, script)
                    shutil.copytree(ROOT / "lib", workspace / "lib")
                    bin_dir = workspace / "bin"
                    bin_dir.mkdir()
                    command = bin_dir / "cubrid_rel"
                    command.write_text(
                        '#!/bin/sh\nprintf "%s\\n" "$TEST_OUTPUT"\nexit "$TEST_EXIT"\n'
                    )
                    command.chmod(0o755)
                    process = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, "CUBRID": str(workspace), "DBMS_RUNALL_MODE": "1",
                             "TEST_OUTPUT": output, "TEST_EXIT": str(exit_code)},
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=10, check=True,
                    )
                    result = json.loads(process.stdout)
                    self.assertEqual(result["item_id"], "D-25")
                    self.assertEqual(result["final_result"], "MANUAL")
                    self.assertEqual(result["command_result"], version)

    def test_approved_build_requires_a_running_server(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", root / "lib")
            bin_dir = root / "bin"
            bin_dir.mkdir()
            cli = bin_dir / "cubrid_rel"
            cli.write_text('#!/bin/sh\necho "CUBRID 11.4.7 (11.4.7.1995-f39ab8c)"\n')
            cli.chmod(0o755)
            proc = subprocess.run(
                ["bash", str(script)],
                env={**os.environ, "CUBRID": str(root), "DBMS_RUNALL_MODE": "1",
                     "CIIP_CUBRID_APPROVED_BUILD": "11.4.7.1995-f39ab8c"},
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=True,
            )
            result = json.loads(proc.stdout)
            self.assertEqual(result["final_result"], "MANUAL")
            self.assertIn("실행 중인", result["inspection"]["summary"])

    @unittest.skipUnless(Path("/proc/self/exe").exists(), "Linux process metadata is required")
    def test_running_build_requires_complete_status_inventory(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            bin_dir = home / "bin"
            bin_dir.mkdir()
            binary = bin_dir / "cub_server"
            shutil.copy2(shutil.which("sleep"), binary)
            version = bin_dir / "cubrid_rel"
            version.write_text('#!/bin/sh\necho "CUBRID 11.4.7 (11.4.7.1995-f39ab8c)"\n')
            cli = bin_dir / "cubrid"
            cli.write_text('#!/bin/sh\nprintf "%s\\n" "$STATUS_OUTPUT"\n'
                           '[ -z "$STATUS_ERROR" ] || printf "%s\\n" "$STATUS_ERROR" >&2\ntrue\n')
            version.chmod(0o755)
            cli.chmod(0o755)
            with subprocess.Popen([binary, "15"]) as server:
                try:
                    if not os.path.samefile(f"/proc/{server.pid}/exe", binary):
                        self.skipTest("The test needs the native executable in /proc/PID/exe")
                    row = f" Server alpha (rel 11.4.7, pid {server.pid})"
                    environment = {
                        **os.environ, "CUBRID": str(home), "DBMS_RUNALL_MODE": "1",
                        "CIIP_CUBRID_APPROVED_BUILD": "11.4.7.1995-f39ab8c",
                        "STATUS_OUTPUT": "@ cubrid server status\n" + row,
                        "STATUS_ERROR": "",
                    }
                    header = "@ cubrid server status"
                    for status, error, expected in (
                        (f"{header}\n{row}", "", "GOOD"),
                        (f"{row}\n{header}", "", "GOOD"),
                        (f"{row}\n{header}\n{row}", "", "MANUAL"),
                        (f"{header}\n{row}\n{header}", "", "MANUAL"),
                        (f"{header}\n{row}\nCould not list the remaining instances", "", "MANUAL"),
                        (f"{header}\n{row}", "Status query incomplete", "MANUAL"),
                        (f"{header}\n{row}\n{row}", "", "MANUAL"),
                        (f"{header}\n{row}\n Server beta (rel 11.4.7, pid {server.pid})", "", "MANUAL"),
                    ):
                        with self.subTest(status=status, error=error):
                            output = subprocess.check_output(
                                ["bash", ROOT / SCRIPT],
                                env={**environment, "STATUS_OUTPUT": status,
                                     "STATUS_ERROR": error},
                                universal_newlines=True, timeout=10,
                            )
                            self.assertEqual(json.loads(output)["final_result"], expected)
                    with self.subTest("installed executable replaced while the server is running"):
                        replacement = bin_dir / "cub_server.new"
                        shutil.copy2(binary, replacement)
                        replacement.replace(binary)
                        self.assertIsNone(server.poll())
                        self.assertFalse(os.path.samefile(f"/proc/{server.pid}/exe", binary))
                        output = subprocess.check_output(
                            ["bash", ROOT / SCRIPT], env=environment, universal_newlines=True, timeout=10,
                        )
                        self.assertEqual(json.loads(output)["final_result"], "MANUAL")
                finally:
                    server.terminate()
