import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WebLogPermissionsTests(unittest.TestCase):
    def test_checks_each_explicit_log_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            first, second, empty, missing = (
                Path(temporary).resolve() / name
                for name in ("first", "second with spaces", "empty", "missing")
            )
            for directory in (first, second, empty):
                directory.mkdir(mode=0o750)
            (first / "access.log").touch(mode=0o640)
            second_log = second / "access.log"
            second_log.touch()
            for mode, paths, expected in (
                (0o644, (), "GOOD"),
                (0o644, (first, second), "VULNERABLE"),
                (0o644, (missing, second), "VULNERABLE"),
                (0o640, (first, second), "GOOD"),
                (0o640, (first, missing), "MANUAL"),
                (0o640, (first, empty), "MANUAL"),
            ):
                second_log.chmod(mode)
                for platform in ("Apache", "JEUS", "Nginx", "Tomcat", "WebtoB"):
                    with self.subTest(platform=platform, paths=paths, mode=oct(mode)):
                        script = ROOT / "03.웹서버" / platform / "WEB26_check.sh"
                        env = {**os.environ, "WS_RUNALL_MODE": "1",
                               f"CIIP_{platform.upper()}_LOG_DIR": str(first)}
                        output = subprocess.check_output(
                            ["bash", script, *paths], env=env, text=True, timeout=10,
                        )
                        self.assertEqual(json.loads(output)["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_checks_log_owner_and_ancestor_owner(self):
        platforms = ("JEUS", "WebtoB", "Apache", "Nginx", "Tomcat")
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve() / "parent"
            logs = parent / "logs"
            logs.mkdir(parents=True, mode=0o750)
            log = logs / "access.log"
            log.touch(mode=0o640)
            for path in (log, logs, parent):
                os.chown(path, 65534, -1)
                try:
                    for platform in platforms:
                        script = ROOT / "03.웹서버" / platform / "WEB26_check.sh"
                        prefix = f"CIIP_{platform.upper()}_LOG_"
                        for approved_uid, expected in (("", "MANUAL"), ("65534", "GOOD")):
                            with self.subTest(path=path.name, platform=platform, approved_uid=approved_uid):
                                output = subprocess.check_output(
                                    ["bash", script], text=True, timeout=10,
                                    env={**os.environ, "WS_RUNALL_MODE": "1",
                                         prefix + "DIR": str(logs), prefix + "UID": approved_uid},
                                )
                                self.assertEqual(json.loads(output)["final_result"], expected)
                finally:
                    os.chown(path, 0, -1)

    def test_log_directory_ancestors(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve() / "parent"
            logs = parent / "logs"
            logs.mkdir(parents=True)
            logs.chmod(0o750)
            (logs / "access.log").touch(mode=0o640)
            for platform in ("JEUS", "WebtoB", "Apache", "Nginx", "Tomcat"):
                script = ROOT / "03.웹서버" / platform / "WEB26_check.sh"
                env = {**os.environ, "WS_RUNALL_MODE": "1",
                       f"CIIP_{platform.upper()}_LOG_DIR": str(logs)}
                for mode, expected in (
                    (0o755, "GOOD"), (0o756, "MANUAL"),
                    (0o757, "VULNERABLE"), (0o1777, "GOOD"),
                ):
                    with self.subTest(platform=platform, mode=oct(mode)):
                        parent.chmod(mode)
                        result = subprocess.check_output(["bash", script], env=env, text=True, timeout=10)
                        self.assertEqual(json.loads(result)["final_result"], expected)

    def test_directory_and_nested_file_permissions(self):
        for platform, variable in (
            ("JEUS", "CIIP_JEUS_LOG_DIR"),
            ("WebtoB", "CIIP_WEBTOB_LOG_DIR"),
            ("Apache", "CIIP_APACHE_LOG_DIR"),
            ("Nginx", "CIIP_NGINX_LOG_DIR"),
            ("Tomcat", "CIIP_TOMCAT_LOG_DIR"),
        ):
            for mode, expected in (
                (0o640, "GOOD"), (0o644, "VULNERABLE"), (None, "MANUAL"), ("linked", "MANUAL"),
            ):
                with self.subTest(platform=platform, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp).resolve()
                    relative = Path("03.웹서버") / platform / "WEB26_check.sh"
                    script = root / relative
                    script.parent.mkdir(parents=True)
                    shutil.copy2(ROOT / relative, script)
                    shutil.copytree(ROOT / "lib", root / "lib")
                    logs = root / "logs with spaces"
                    nested = logs / "archive"
                    nested.mkdir(parents=True)
                    logs.chmod(0o750)
                    nested.chmod(0o750)
                    if platform in {"Apache", "Nginx"}:
                        pidfile = logs / ("httpd.pid" if platform == "Apache" else "nginx.pid")
                        pidfile.touch()
                        pidfile.chmod(0o644)
                    if mode == "linked":
                        (nested / "access.log").symlink_to("/dev/stdout")
                    elif mode is not None:
                        log = nested / "access.log"
                        log.write_text("fixture-secret")
                        log.chmod(mode)
                    output = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, variable: str(logs), "WS_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True, timeout=10,
                    ).stdout
                    result = json.loads(output)
                    self.assertEqual(result["item_id"], "WEB-26")
                    self.assertEqual(result["final_result"], expected)
                    self.assertNotIn("fixture-secret", output)

    @unittest.skipUnless(hasattr(os, "setxattr"), "Linux ACL xattrs are needed")
    def test_extended_acl_requires_review(self):
        import struct

        with tempfile.TemporaryDirectory() as tmp:
            logs = Path(tmp).resolve()
            log = logs / "access.log"
            log.touch()
            log.chmod(0o640)
            undefined = 0xffffffff
            acl = struct.pack("<I", 2) + b"".join(
                struct.pack("<HHI", tag, permissions, identifier)
                for tag, permissions, identifier in (
                    (1, 6, undefined), (2, 4, 65534), (4, 4, undefined),
                    (16, 4, undefined), (32, 0, undefined),
                )
            )
            try:
                os.setxattr(log, "system.posix_acl_access", acl)
            except OSError as error:
                self.skipTest(f"ACL unavailable: {error}")
            for platform, variable in (
                ("Nginx", "CIIP_NGINX_LOG_DIR"),
                ("Tomcat", "CIIP_TOMCAT_LOG_DIR"),
            ):
                with self.subTest(platform=platform):
                    script = ROOT / "03.웹서버" / platform / "WEB26_check.sh"
                    output = subprocess.check_output(
                        ["bash", script],
                        env={**os.environ, "WS_RUNALL_MODE": "1", variable: str(logs)},
                        text=True, timeout=10,
                    )
                    self.assertEqual(json.loads(output)["final_result"], "MANUAL")
