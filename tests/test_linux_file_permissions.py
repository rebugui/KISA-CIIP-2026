import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux permission checks")
class LinuxFilePermissionTests(unittest.TestCase):
    def test_orphan_scan_selects_local_mounts_and_decodes_mount_paths(self):
        mount_table = (
            "/ overlay overlay\n"
            "/data/ciip\\x20storage tmpfs tmpfs\n"
            "/archive /dev/vdb1 ext4\n"
            "/managed /dev/mapper/volume customfs\n"
            "/backup host:/export nfs4\n"
            "/shared //host/share cifs\n"
            "/proc proc proc\n"
            "/dev/shm shm tmpfs\n"
        )
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; linux_local_mount_paths', "bash",
             ROOT / "lib/linux_filesystem_scan.sh"],
            input=mount_table.encode(), capture_output=True, check=True, timeout=10,
        )
        self.assertEqual(result.stdout.split(b"\0"), [
            b"/data/ciip storage", b"/archive", b"/managed", b"",
        ])

    def test_failed_mount_inventory_retains_confirmed_root_findings(self):
        command = '''
            source "$1"
            source "$2"
            findmnt() { return 1; }
            stat() { printf '42\n'; }
            find() { printf '%s' "$TEST_FIND_OUTPUT"; }
            audit_linux_orphan_ownership
            printf '%s' "$diagnosis_result"
        '''
        for output, expected in (("", "MANUAL"), ("42\n", "VULNERABLE")):
            with self.subTest(output=output):
                result = subprocess.check_output(
                    ["bash", "-o", "pipefail", "-c", command, "bash",
                     ROOT / "lib/unix_orphan_ownership.sh", ROOT / "lib/linux_filesystem_scan.sh"],
                    env={**os.environ, "TEST_FIND_OUTPUT": output}, text=True, timeout=10,
                )
                self.assertEqual(result, expected)

    def test_world_writable_default_needs_mount_inventory_but_explicit_scope_does_not(self):
        command = '''
            source "$1"
            source "$2"
            shift 2
            findmnt() { return 1; }
            find() { :; }
            audit_linux_world_writable "$@"
            printf '%s' "$diagnosis_result"
        '''
        with tempfile.TemporaryDirectory() as directory:
            for roots, expected in (([], "MANUAL"), ([directory], "GOOD")):
                with self.subTest(roots=roots):
                    result = subprocess.check_output(
                        ["bash", "-o", "pipefail", "-c", command, "bash",
                         ROOT / "lib/linux_filesystem_scan.sh", ROOT / "lib/linux_file_permissions.sh",
                         *roots],
                        text=True, timeout=10,
                    )
                    self.assertEqual(result, expected)

    @unittest.skipUnless(shutil.which("setfacl"), "setfacl is needed for ACL checks")
    def test_mode_compliant_file_with_named_acl_requires_review(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "cron-config"
            fixture.touch(mode=0o640)
            library = ROOT / "lib/linux_file_permissions.sh"
            command = [
                "bash", "-c",
                'source "$1"; stat() { printf "0:640:root\n"; }; '
                'audit_linux_root_file "$2" 0640; printf "%s" "$diagnosis_result"',
                "bash", library, fixture,
            ]
            self.assertEqual(subprocess.check_output(command, text=True, timeout=10), "GOOD")
            subprocess.run(["setfacl", "-m", "u:65534:r", fixture], check=True, timeout=10)
            self.assertEqual(fixture.stat().st_mode & 0o777, 0o640)
            self.assertEqual(subprocess.check_output(command, text=True, timeout=10), "MANUAL")

    def test_rejects_execute_bits_below_numeric_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            stat = Path(directory) / "stat"
            stat.write_text('#!/bin/sh\nprintf "0:%s:root\\n" "$TEST_MODE"\n')
            stat.chmod(0o755)
            for platform in ("Debian", "RedHat"):
                for item, name, good, bad in (
                    (16, "passwd", "644", "641"),
                    (18, "shadow", "400", "100"),
                    (19, "hosts", "644", "641"),
                    (22, "services", "644", "641"),
                ):
                    script = ROOT / f"01.Unix서버/{platform}/U{item}_check.sh"
                    present = Path("/etc", name).is_file()
                    for mode, expected in ((good, "GOOD"), (bad, "VULNERABLE")):
                        with self.subTest(platform=platform, item=item, mode=mode):
                            result = subprocess.run(
                                ["bash", script], capture_output=True, text=True, check=True, timeout=10,
                                env={**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                                     "TEST_MODE": mode, "UNIX_RUNALL_MODE": "1"},
                            )
                            record = json.loads(result.stdout[result.stdout.index("{"):])
                            self.assertEqual(record["item_id"], f"U-{item:02d}")
                            self.assertEqual(record["final_result"], expected if present else "MANUAL")

    @unittest.skipUnless(
        any(path.is_dir() for path in (
            Path("/etc/init.d"), Path("/etc/rc.d"), Path("/etc/systemd/system"),
            *Path("/etc").glob("rc[0-6S].d"),
        )),
        "a startup directory is required to exercise the scan",
    )
    def test_startup_writes_are_checked_at_both_permission_levels(self):
        with tempfile.TemporaryDirectory() as directory:
            find = Path(directory) / "find"
            find.write_text('#!/bin/sh\nprintf "0:%s:regular file:0:0\\n0:%s:directory:0:0\\n" "$TEST_MODE" "$TEST_DIR_MODE"\n')
            find.chmod(0o755)
            for platform in ("Debian", "RedHat"):
                script = ROOT / f"01.Unix서버/{platform}/U17_check.sh"
                for mode, dir_mode, expected in (
                    ("644", "755", "GOOD"), ("664", "755", "MANUAL"), ("666", "755", "VULNERABLE"),
                    ("644", "775", "MANUAL"), ("644", "777", "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, mode=mode, dir_mode=dir_mode):
                        result = subprocess.run(
                            ["bash", script], capture_output=True, text=True, check=True, timeout=10,
                            env={**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                                 "TEST_MODE": mode, "TEST_DIR_MODE": dir_mode, "UNIX_RUNALL_MODE": "1"},
                        )
                        record = json.loads(result.stdout[result.stdout.index("{"):])
                        self.assertEqual(record["item_id"], "U-17")
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0, "root is required for startup ownership fixtures")
    def test_startup_scans_generated_and_attached_systemd_units(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            library = root / "lib/linux_startup_permissions.sh"
            library.write_text(re.sub(
                r"(?<![\w/])/(?:etc|run|usr/local/lib|usr/lib|lib)/",
                lambda match: f"{root}{match[0]}", library.read_text(),
            ))
            script = root / "unix" / "platform" / "U17_check.sh"
            script.parent.mkdir(parents=True)
            for platform in ("Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / script.name
                shutil.copyfile(source, script)
                for location in (
                    "run/systemd/generator.early", "run/systemd/generator",
                    "run/systemd/generator.late", "run/systemd/system.attached",
                    "etc/systemd/system.attached",
                ):
                    with self.subTest(platform=platform, location=location):
                        unit = root / location / "ciip.mount"
                        unit.parent.mkdir(parents=True, exist_ok=True)
                        unit.touch()
                        for mode, expected in ((0o644, "GOOD"), (0o666, "VULNERABLE")):
                            unit.chmod(mode)
                            result = subprocess.check_output(
                                ["bash", script], text=True, timeout=10,
                                env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            )
                            self.assertEqual(json.loads(result)["final_result"], expected)
                        unit.unlink()

    @unittest.skipUnless(os.geteuid() == 0, "root is required for startup ownership fixtures")
    def test_startup_checks_parents_of_external_unit_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            library = root / "lib/linux_startup_permissions.sh"
            library.write_text(re.sub(
                r"(?<![\w/])/(?:etc|run|usr/local/lib|usr/lib|lib)/",
                lambda match: f"{root}{match[0]}", library.read_text(),
            ))
            script = root / "unix" / "platform" / "U17_check.sh"
            script.parent.mkdir(parents=True)
            units = root / "etc/systemd/system"
            units.mkdir(parents=True)
            parent = root / "separate units" / "nested"
            parent.mkdir(parents=True)
            target = parent / "ciip.service"
            target.touch(mode=0o644)
            lexical = root / "directory alias"
            lexical.mkdir()
            (lexical / "hop").symlink_to(parent, target_is_directory=True)
            (units / "ciip.service").symlink_to(lexical / "hop" / target.name)
            for platform in ("Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / script.name
                shutil.copyfile(source, script)
                for candidate, mode, expected in (
                    (parent, 0o777, "VULNERABLE"),
                    (parent.parent, 0o777, "VULNERABLE"),
                    (lexical, 0o777, "VULNERABLE"),
                    (parent, 0o1777, "MANUAL"),
                ):
                    with self.subTest(platform=platform, candidate=candidate, mode=mode):
                        candidate.chmod(mode)
                        result = subprocess.check_output(
                            ["bash", script], text=True, timeout=10,
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        )
                        self.assertEqual(json.loads(result)["final_result"], expected)
                        candidate.chmod(0o755)

    @unittest.skipUnless(Path("/etc/pam.d/su").is_file(), "su PAM configuration is required")
    def test_su_group_execute_requires_authorization_review(self):
        with tempfile.TemporaryDirectory() as directory:
            tools = Path(directory)
            stat = tools / "stat"
            stat.write_text(
                '#!/bin/sh\n'
                'case "$2" in\n'
                '  %a) printf "%s\\n" "$TEST_MODE" ;;\n'
                '  %u:%g) printf "0:65534\\n" ;;\n'
                '  *) exec /usr/bin/stat "$@" ;;\n'
                'esac\n',
                encoding="utf-8",
            )
            sed = tools / "sed"
            sed.write_text(
                '#!/bin/sh\n'
                '[ "$2" = /etc/pam.d/su ] && exit 0\n'
                'exec /usr/bin/sed "$@"\n',
                encoding="utf-8",
            )
            stat.chmod(0o755)
            sed.chmod(0o755)
            for platform in ("Debian", "RedHat"):
                script = ROOT / f"01.Unix서버/{platform}/U06_check.sh"
                for mode, expected in (("4700", "GOOD"), ("4750", "MANUAL")):
                    with self.subTest(platform=platform, mode=mode):
                        result = subprocess.run(
                            ["bash", script], capture_output=True, text=True, check=True, timeout=10,
                            env={**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                                 "TEST_MODE": mode, "UNIX_RUNALL_MODE": "1"},
                        )
                        record = json.loads(result.stdout[result.stdout.index("{"):])
                        self.assertEqual(record["item_id"], "U-06")
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "U-14 requires a root inspection session")
    def test_u14_directory_mode_does_not_override_path_position_verdict(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            directory.chmod(0o777)
            for platform in ("Debian", "RedHat", "AIX", "HP-UX", "Solaris"):
                with self.subTest(platform=platform):
                    script = ROOT / f"01.Unix서버/{platform}/U14_check.sh"
                    run = subprocess.run(
                        ["/bin/bash", script], cwd="/", capture_output=True, text=True,
                        env={**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                             "CIIP_U14_SESSION_PATH": f"{directory}:/usr/bin:/bin",
                             "UNIX_RUNALL_MODE": "1"},
                        check=True, timeout=10,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "GOOD")
                    if platform != "RedHat":
                        self.assertIn(str(directory), record["command_result"])

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "U-14 requires a root inspection session")
    def test_path_current_directory_entry_position(self):
        for platform in ("Debian", "RedHat", "AIX", "HP-UX", "Solaris"):
            script = ROOT / f"01.Unix서버/{platform}/U14_check.sh"
            for inspected_path, expected in (
                ("", "MANUAL"),
                (".", "VULNERABLE"),
                (":/usr/bin:/bin", "VULNERABLE"),
                ("/usr/bin::/bin", "VULNERABLE"),
                (".:/usr/bin:/bin", "VULNERABLE"),
                ("/usr/bin:.:/bin", "VULNERABLE"),
                ("/usr/bin:/bin:", "GOOD"),
                ("/usr/bin:/bin:.", "GOOD"),
            ):
                with self.subTest(platform=platform, inspected_path=inspected_path):
                    run = subprocess.run(
                        ["/bin/bash", script], cwd="/", capture_output=True, text=True,
                        env={**os.environ, "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                             "CIIP_U14_SESSION_PATH": inspected_path, "UNIX_RUNALL_MODE": "1"},
                        timeout=10,
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["item_id"], "U-14")
                    self.assertEqual(record["final_result"], expected)
