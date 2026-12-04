import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("08.DBMS/CUBRID/D14_check.sh")


class CubridConfigPermissionsTests(unittest.TestCase):
    def test_install_parent_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve() / "parent"
            home = parent / "install"
            (home / "bin").mkdir(parents=True)
            (home / "bin" / "cub_server").touch()
            (home / "conf").mkdir()
            config = home / "conf" / "cubrid.conf"
            config.touch()
            config.chmod(0o640)
            env = {**os.environ, "CUBRID": str(home), "DBMS_RUNALL_MODE": "1"}

            for mode, expected in (
                (0o755, "GOOD"),
                (0o775, "MANUAL"),
                (0o777, "VULNERABLE"),
                (0o1777, "GOOD"),
            ):
                with self.subTest(mode=oct(mode)):
                    parent.chmod(mode)
                    output = subprocess.check_output(
                        ["bash", str(ROOT / SCRIPT)], env=env, encoding="utf-8", timeout=10,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)

    def test_config_and_directory_modes(self):
        for config, directory, home, has_server, expected in (
            (0o600, 0o750, 0o755, True, "GOOD"),
            (0o640, 0o755, 0o755, True, "GOOD"),
            (0o640, 0o755, 0o777, True, "VULNERABLE"),
            (0o640, 0o755, 0o775, True, "MANUAL"),
            (0o640, 0o777, 0o755, True, "VULNERABLE"),
            (0o640, 0o756, 0o755, True, "MANUAL"),
            (0o640, 0o757, 0o755, True, "VULNERABLE"),
            (0o666, 0o755, 0o755, True, "VULNERABLE"),
            (0o660, 0o755, 0o755, True, "MANUAL"),
            (0o755, 0o755, 0o755, True, "MANUAL"),
            (0o640, 0o755, 0o755, False, "MANUAL"),
            (None, 0o755, 0o755, True, "MANUAL"),
        ):
            with self.subTest(config=config, directory=directory, home=home, has_server=has_server):
                with tempfile.TemporaryDirectory() as temporary:
                    workspace = Path(temporary).resolve()
                    script = workspace / SCRIPT
                    script.parent.mkdir(parents=True)
                    shutil.copy2(ROOT / SCRIPT, script)
                    shutil.copytree(ROOT / "lib", workspace / "lib")
                    conf = workspace / "install dir" / "conf"
                    conf.mkdir(parents=True)
                    if has_server:
                        server = conf.parent / "bin" / "cub_server"
                        server.parent.mkdir()
                        server.touch()
                    if config is not None:
                        file = conf / "cubrid.conf"
                        file.write_text("test-only-secret", encoding="utf-8")
                        file.chmod(config)
                    conf.chmod(directory)
                    conf.parent.chmod(home)
                    process = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, "CUBRID": str(conf.parent), "DBMS_RUNALL_MODE": "1"},
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-8", timeout=10, check=True,
                    )
                    result = json.loads(process.stdout)
                    self.assertEqual(result["item_id"], "D-14")
                    self.assertEqual(result["final_result"], expected)
                    self.assertNotIn("test-only-secret", process.stdout)

    @unittest.skipUnless(shutil.which("setfacl"), "setfacl is required for POSIX ACL checks")
    def test_extended_acl_prevents_a_good_verdict(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary).resolve()
            script = workspace / SCRIPT
            script.parent.mkdir(parents=True)
            shutil.copy2(ROOT / SCRIPT, script)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            home = workspace / "install"
            (home / "bin").mkdir(parents=True)
            server = home / "bin" / "cub_server"
            server.touch()
            conf = home / "conf"
            conf.mkdir()
            config = conf / "cubrid.conf"
            config.touch()
            config.chmod(0o640)
            env = {**os.environ, "CUBRID": str(home), "DBMS_RUNALL_MODE": "1"}

            for change, expected in (
                (None, "GOOD"),
                (["-m", "u:65534:r--", server], "MANUAL"),
                (["-b", server], "GOOD"),
                (["-m", "u:65534:r--", config], "MANUAL"),
                (["-b", config], "GOOD"),
                (["-m", "u:65534:r-x", workspace], "MANUAL"),
                (["-b", workspace], "GOOD"),
                (["-m", "d:u:65534:r-x", conf], "MANUAL"),
            ):
                with self.subTest(change=change):
                    if change:
                        subprocess.run(["setfacl", *map(str, change)], check=True, timeout=10)
                    self.assertEqual(config.stat().st_mode & 0o777, 0o640)
                    output = subprocess.check_output(["bash", str(script)], env=env, encoding="utf-8", timeout=10)
                    self.assertEqual(json.loads(output)["final_result"], expected)

    def test_server_owner_requires_a_protected_binary_and_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary).resolve() / "install"
            bin_dir = home / "bin"
            bin_dir.mkdir(parents=True)
            server = bin_dir / "cub_server"
            server.touch()
            conf = home / "conf"
            conf.mkdir()
            config = conf / "cubrid.conf"
            config.touch()
            config.chmod(0o640)
            env = {**os.environ, "CUBRID": str(home), "DBMS_RUNALL_MODE": "1"}

            for directory_mode, server_mode, expected in (
                (0o755, 0o755, "GOOD"),
                (0o775, 0o755, "MANUAL"),
                (0o777, 0o755, "MANUAL"),
                (0o755, 0o775, "MANUAL"),
                (0o755, 0o777, "MANUAL"),
            ):
                with self.subTest(directory_mode=directory_mode, server_mode=server_mode):
                    bin_dir.chmod(directory_mode)
                    server.chmod(server_mode)
                    output = subprocess.check_output(
                        ["bash", str(ROOT / SCRIPT)], env=env, encoding="utf-8", timeout=10,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)
            real_bin = home / "real-bin"
            bin_dir.rename(real_bin)
            bin_dir.symlink_to(real_bin, target_is_directory=True)
            real_bin.chmod(0o755)
            (real_bin / "cub_server").chmod(0o755)
            output = subprocess.check_output(
                ["bash", str(ROOT / SCRIPT)], env=env, encoding="utf-8", timeout=10,
            )
            self.assertEqual(json.loads(output)["final_result"], "MANUAL")
