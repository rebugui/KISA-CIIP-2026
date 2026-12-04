import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux login banner checks")
class LinuxLoginBannerTests(unittest.TestCase):
    def test_telnet_banner_evidence_with_inetd_bind_address(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checks = root / "platform" / "checks"
            checks.mkdir(parents=True)
            shutil.copytree(ROOT / "lib", root / "lib")
            helper = root / "lib" / "linux_inet_services.sh"
            helper.write_text(helper.read_text().replace("/etc/", f"{root}/etc/"))
            config = root / "etc" / "inetd.conf"
            config.parent.mkdir()
            script = checks / "U62_check.sh"
            for platform in ("Debian", "RedHat"):
                source = (ROOT / "01.Unix서버" / platform / script.name).read_text()
                script.write_text(source.replace("/etc/", f"{root}/etc/"))
                for service, expected in (
                    ("telnet", "GNU 기본 호스트 인사말"),
                    ("127.0.0.1:telnet", "GNU 기본 호스트 인사말"),
                    ("[::1]:telnet", "GNU 기본 호스트 인사말"),
                    ("#127.0.0.1:telnet", None),
                ):
                    with self.subTest(platform=platform, service=service):
                        config.write_text(
                            f"{service} stream tcp nowait root /usr/sbin/telnetd telnetd\n",
                        )
                        run = subprocess.run(
                            ["bash", "-c",
                             'dpkg-query() { printf installed; }; export -f dpkg-query; '
                             'exec bash "$1"', "test", str(script)],
                            cwd=root, env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, timeout=10, check=True,
                        )
                        result = json.loads(run.stdout)
                        evidence = result["command_result"]
                        self.assertEqual("Telnet inetd GNU 기본 호스트 인사말" in evidence,
                                         expected is not None)

    def test_global_ssh_banner_requires_scope_review(self):
        cases = (
            ("# Match User root\n# Include /etc/example\n", "GOOD"),
            ("  mAtCh User root\n    Banner none\n", "MANUAL"),
            ("\tInclude /etc/ssh/sshd_config.d/*.conf\n", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            checks = root / "platform" / "checks"
            checks.mkdir(parents=True)
            (root / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            script = checks / "U62_check.sh"
            config = root / "sshd_config"
            banner = root / "banner"
            banner.write_text("Warning: CIIP test banner text\n", encoding="utf-8")

            commands = root / "bin"
            commands.mkdir()
            for name, body in (
                ("sshd", 'printf "banner %s\\n" "$CIIP_TEST_BANNER"'),
                ("ss", "exit 0"),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                command.chmod(0o755)
            env = {**os.environ, "PATH": f"{commands}:{os.environ['PATH']}",
                   "UNIX_RUNALL_MODE": "1", "CIIP_TEST_BANNER": str(banner)}

            for platform in ("Debian", "RedHat"):
                source = (ROOT / "01.Unix서버" / platform / script.name).read_text(encoding="utf-8")
                for original, replacement in (
                    ("/etc/ssh/sshd_config", config),
                    ("/etc/issue", banner),
                    ("/etc/motd", banner),
                ):
                    source = source.replace(original, str(replacement))
                script.write_text(source, encoding="utf-8")
                for extra, verdict in cases:
                    with self.subTest(platform=platform, extra=extra):
                        config.write_text(f"Banner {banner}\n{extra}", encoding="utf-8")
                        run = subprocess.run(
                            ["bash", str(script)], cwd=root, env=env,
                            capture_output=True, text=True, timeout=10,
                        )
                        self.assertEqual(run.returncode, 0, run.stderr)
                        result = json.loads(run.stdout)
                        self.assertEqual(result["final_result"], verdict)
                        self.assertEqual(
                            "SSH Include·Match 적용 범위" in run.stdout, verdict == "MANUAL",
                        )
                        self.assertNotIn("CIIP test banner text", run.stdout)
