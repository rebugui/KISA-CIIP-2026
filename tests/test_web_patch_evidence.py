import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WebPatchEvidenceTests(unittest.TestCase):
    def test_apache_uses_the_server_binary_when_available(self):
        script = ROOT / "03.웹서버/Apache/WEB25_check.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, version in (("apache2ctl", "2.4.62"), ("apache2", "2.4.71")):
                command = root / name
                command.write_text(f'#!/bin/sh\necho "Server version: Apache/{version}"\n')
                command.chmod(0o755)
            run = subprocess.run(
                ["bash", script],
                env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                     "WS_RUNALL_MODE": "1", "CIIP_APACHE_SERVICE_PID": "invalid"},
                check=True, capture_output=True, text=True, timeout=10,
            )
            record = json.loads(run.stdout)
            self.assertEqual(record["final_result"], "MANUAL")
            self.assertEqual(record["command_result"], "2.4.71\n실행 파일 일치 여부 확인 불가")

    def test_apache_records_the_version_command_owning_package(self):
        script = ROOT / "03.웹서버/Apache/WEB25_check.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            executable = root / "apache2ctl"
            executable.write_text('#!/bin/sh\necho "Server version: Apache/2.4.71"\n')
            rpm = root / "rpm"
            rpm.write_text(
                '#!/bin/sh\n[ -n "$TEST_RPM" ] || exit 1\n'
                '[ "$1" = -qf ] && [ "$5" = "$TEST_EXECUTABLE" ] || exit 2\n'
                'printf "%s\\n" "$TEST_RPM"\n'
            )
            dpkg = root / "dpkg-query"
            dpkg.write_text(
                '#!/bin/sh\n[ -n "$TEST_DEB" ] || exit 1\n'
                'case "$1" in\n'
                '    -S) [ "$3" = "$TEST_EXECUTABLE" ] || exit 2; printf "apache2: %s\\n" "$3" ;;\n'
                '    -W) [ "$4" = apache2 ] || exit 2; printf "%s\\n" "$TEST_DEB" ;;\n'
                '    *) exit 2 ;;\n'
                'esac\n'
            )
            for command in (executable, rpm, dpkg):
                command.chmod(0o755)
            for installed_rpm, installed_deb, expected in (
                ("httpd 2.4.71-13.el9.aarch64", "", "httpd 2.4.71-13.el9.aarch64"),
                ("", "apache2 2.4.71-1~deb13u1 installed", "apache2 2.4.71-1~deb13u1"),
                ("", "apache2 2.4.71-1~deb13u1 config-files", ""),
                ("httpd 2.4.71\nhttpd 2.4.72", "", ""),
                ("", "", ""),
            ):
                with self.subTest(rpm=installed_rpm, deb=installed_deb):
                    run = subprocess.run(
                        ["bash", script],
                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "WS_RUNALL_MODE": "1", "TEST_EXECUTABLE": str(executable),
                             "TEST_RPM": installed_rpm, "TEST_DEB": installed_deb},
                        check=True, capture_output=True, text=True, timeout=10,
                    )
                    record = json.loads(run.stdout)
                    self.assertEqual(record["final_result"], "MANUAL")
                    evidence = "2.4.71"
                    if expected:
                        evidence += f"\n조회 명령 패키지 {expected}"
                    self.assertEqual(record["command_result"], evidence)

    def test_installed_versions_are_collected_for_manual_patch_review(self):
        for platform, variable, executable, flag, output, expected in (
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion", "JEUS 9.1.2", "9.1.2"),
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion",
             "JEUS 9.1 (9.1.0.0-b63)", "9.1 (9.1.0.0-b63)"),
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion",
             "JEUS 9.1 (9.1.0.0-b63)\nJEUS 9.1 (9.1.0.0-b64)", ""),
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion", "unrecognized output", ""),
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion", "JEUS 9.1.2\nJEUS 9.1.3", ""),
            ("JEUS", "JEUS_HOME", "jeusadmin", "-fullversion", "JEUS 9.1.2\nJEUS 9.1.2", "9.1.2"),
            ("WebtoB", "WEBTOBDIR", "wscfl", "-v", "WebtoB 5.0 Fix#4", "5.0 Fix#4"),
            ("WebtoB", "WEBTOB_HOME", "wsadmin", "--version", "WebtoB 6.1.1.10 Linux B19", "6.1.1.10 B19"),
            ("WebtoB", "WEBTOB6_HOME_PATH", "wsadmin", "--version", "Version: WEBTOB 6.0 Fix #0", "6.0 Fix #0"),
            ("WebtoB", "WEBTOB_HOME", "webtob", "-v", "Version: WebtoB 6 Fix #1 Linux B0 epoll", "6 Fix #1 B0"),
            ("WebtoB", "WEBTOBDIR", "wscfl", "-v",
             "Version=WebtoB 5.0 SP 0 Fix #0 Linux-K2.6_x86 FD16384 B41 epoll 2016/02/03",
             "5.0 SP 0 Fix #0 B41"),
            ("WebtoB", "WEBTOB_HOME", "wsadmin", "--version",
             "| WebtoB Version: WebtoB 6 Linux B19 epoll 2025.04.07 |", "6 B19"),
            ("WebtoB", "WEBTOB_HOME", "wsadmin", "--version",
             "WebtoB Version: WebtoB 6 Linux B19\nVersion: WebtoB 6 Linux B20", ""),
        ):
            with self.subTest(platform=platform, output=output), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("03.웹서버") / platform / "WEB25_check.sh"
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                home = root / "install dir"
                (home / "bin").mkdir(parents=True)
                tool = home / "bin" / executable
                tool.write_text(
                    '#!/bin/sh\n[ "$1" = "$TEST_FLAG" ] || exit 2\n'
                    'printf "%s\\n" "$TEST_VERSION" "Unrelated test-only-secret"\n'
                )
                tool.chmod(0o755)
                result = subprocess.run(
                    ["bash", str(script)],
                    env={**{key: value for key, value in os.environ.items()
                            if key not in {"JEUS_HOME", "WEBTOB_HOME", "WEBTOB6_HOME_PATH", "WEBTOBDIR"}},
                         variable: str(home), "TEST_FLAG": flag,
                         "TEST_VERSION": output, "WS_RUNALL_MODE": "1"},
                    check=True, capture_output=True, text=True, timeout=10,
                )
                record = json.loads(result.stdout)
                self.assertEqual(record["item_id"], "WEB-25")
                self.assertEqual(record["final_result"], "MANUAL")
                self.assertEqual(record["command_result"], expected)
                self.assertNotIn("test-only-secret", result.stdout)

    def test_webtob_rejects_conflicting_installation_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            modern, legacy = root / "modern", root / "legacy"
            (modern / "bin").mkdir(parents=True)
            (legacy / "bin").mkdir(parents=True)
            (modern / "samples").mkdir()
            (modern / "samples/example.txt").touch()
            command = modern / "bin/wsadmin"
            command.write_text(f'#!/bin/sh\ntouch "{root / "invoked"}"\necho WebtoB 6.1\n')
            command.chmod(0o755)
            env = {**os.environ, "WEBTOB_HOME": str(modern), "WEBTOB6_HOME_PATH": "",
                   "WEBTOBDIR": str(legacy), "WS_RUNALL_MODE": "1"}
            for item in ("07", "25"):
                with self.subTest(item=item):
                    script = ROOT / "03.웹서버" / "WebtoB" / f"WEB{item}_check.sh"
                    output = subprocess.check_output(["bash", script], env=env, text=True, timeout=10)
                    self.assertEqual(json.loads(output)["final_result"], "MANUAL")
                    self.assertFalse((root / "invoked").exists())

    def test_nginx_evidence_uses_only_a_successful_version_banner(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            tool = root / "nginx"
            tool.write_text('#!/bin/sh\n[ "$1" = -v ] || exit 2\n'
                            'printf "%s\\n" "$TEST_VERSION" "unrelated output" >&2\n'
                            'exit "$TEST_EXIT"\n')
            tool.chmod(0o755)
            dpkg = root / "dpkg-query"
            dpkg.write_text(
                '#!/bin/sh\n[ -n "$TEST_PACKAGE" ] || exit 1\n'
                'if [ "$1" = -S ]; then printf "nginx: %s\\n" "$3"; '
                'else printf "nginx %s installed\\n" "$TEST_PACKAGE"; fi\n'
            )
            dpkg.chmod(0o755)
            script = ROOT / "03.웹서버/Nginx/WEB25_check.sh"
            for banner, exit_code, package, expected in (
                ("nginx version: nginx/1.30.8", "0", "", "1.30.8"),
                ("nginx version: nginx/1.26.3", "0", "1.26.3-3+deb13u12",
                 "1.26.3\n조회 명령 패키지 nginx 1.26.3-3+deb13u12"),
                ("nginx version: nginx/1.30.8", "1", "1.30.8-1", ""),
                ("other version: nginx/1.30.8", "0", "", ""),
            ):
                with self.subTest(banner=banner, exit_code=exit_code):
                    run = subprocess.run(
                        ["bash", script],
                        env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_NGINX_SERVICE_PID": "",
                             "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "TEST_VERSION": banner, "TEST_EXIT": exit_code, "TEST_PACKAGE": package},
                        check=True, capture_output=True, text=True, timeout=10,
                    )
                    record = json.loads(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "MANUAL")
                    self.assertEqual(record["command_result"], expected)
                    self.assertNotIn("unrelated output", run.stdout)
