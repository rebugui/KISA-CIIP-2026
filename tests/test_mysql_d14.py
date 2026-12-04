import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "08.DBMS/mysql/D14_check.sh"


class MysqlConfigurationPermissionsTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_unverified_configuration_owner_requires_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve() / "etc"
            root.mkdir(mode=0o755)
            parent = root / "conf"
            parent.mkdir(mode=0o755)
            config = parent / "my.cnf"
            config.write_text("[mysqld]\n", encoding="utf-8")
            config.chmod(0o640)
            for path in (config, parent, root):
                with self.subTest(path=path.name):
                    os.chown(path, 65534, -1)
                    try:
                        output = subprocess.check_output(
                            ["bash", SCRIPT, config], text=True, timeout=10,
                            env={**os.environ, "DBMS_RUNALL_MODE": "1"},
                        )
                        self.assertEqual(json.loads(output)["final_result"], "MANUAL")
                    finally:
                        os.chown(path, 0, -1)

    @unittest.skipUnless(hasattr(os, "setxattr"), "Linux POSIX ACL xattrs are needed")
    def test_acl_on_option_file_or_parent_requires_review(self):
        import struct

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            config = root / "my.cnf"
            config.write_text("[mysqld]\n")
            env = {**os.environ, "DBMS_RUNALL_MODE": "1"}
            for path, mode in ((config, 0o640), (root, 0o750)):
                with self.subTest(path=path.name):
                    config.chmod(0o640)
                    root.chmod(0o750)
                    group = (mode >> 3) & 7
                    acl = struct.pack("<I", 2) + b"".join(
                        struct.pack("<HHi", tag, permissions, uid)
                        for tag, permissions, uid in (
                            (1, (mode >> 6) & 7, -1), (2, group, 65534),
                            (4, group, -1), (16, group, -1), (32, 0, -1),
                        )
                    )
                    try:
                        os.setxattr(path, "system.posix_acl_access", acl)
                    except OSError as error:
                        self.skipTest(f"POSIX ACL unavailable: {error}")
                    self.assertEqual(path.stat().st_mode & 0o777, mode)
                    output = subprocess.check_output(
                        ["bash", SCRIPT, config], text=True, timeout=10, env=env,
                    )
                    self.assertEqual(json.loads(output)["final_result"], "MANUAL")
                    os.removexattr(path, "system.posix_acl_access")

    def test_config_includes_are_checked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            config = root / "my.cnf"
            included = root / "extras"
            included.mkdir()
            extra = included / "server.cnf"
            extra.write_text("[mysqld]\n# fixture-only\n")
            config.write_text(f"[mysqld]\n!includedir {included}\n")
            config.chmod(0o600)
            for mode, expected in ((0o640, "GOOD"), (0o644, "VULNERABLE"), (None, "MANUAL")):
                with self.subTest(mode=mode):
                    if mode is None:
                        extra.unlink()
                        extra.symlink_to(config)
                    else:
                        extra.chmod(mode)
                    result = subprocess.check_output(
                        ["bash", SCRIPT, config], text=True, timeout=10,
                        env={**os.environ, "DBMS_RUNALL_MODE": "1"},
                    )
                    self.assertEqual(json.loads(result)["final_result"], expected)
                    self.assertNotIn("fixture-only", result)

    def test_writable_parent_can_allow_configuration_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            config = root / "my.cnf"
            config.write_text("[mysqld]\n")
            config.chmod(0o640)
            for mode, expected in (
                (0o755, "GOOD"), (0o756, "MANUAL"), (0o757, "VULNERABLE"),
                (0o775, "MANUAL"), (0o777, "VULNERABLE"),
            ):
                with self.subTest(mode=oct(mode)):
                    root.chmod(mode)
                    stdout = subprocess.check_output(
                        ["bash", SCRIPT, config], text=True, timeout=10,
                        env={**os.environ, "DBMS_RUNALL_MODE": "1"},
                    )
                    self.assertEqual(json.loads(stdout)["final_result"], expected)

    def test_option_file_ancestor_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            config_directory = root / "conf"
            config_directory.mkdir()
            config = config_directory / "my.cnf"
            config.write_text("[mysqld]\n")
            config.chmod(0o640)
            for mode, expected in (
                (0o755, "GOOD"), (0o775, "MANUAL"),
                (0o777, "VULNERABLE"), (0o1777, "GOOD"),
            ):
                with self.subTest(mode=oct(mode)):
                    root.chmod(mode)
                    stdout = subprocess.check_output(
                        ["bash", SCRIPT, config], text=True, timeout=10,
                        env={**os.environ, "DBMS_RUNALL_MODE": "1"},
                    )
                    self.assertEqual(json.loads(stdout)["final_result"], expected)
