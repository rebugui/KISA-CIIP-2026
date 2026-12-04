import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = ("AIX", "HP-UX", "Solaris")
if sys.platform.startswith("linux"):
    PLATFORMS += ("Debian", "RedHat")


@unittest.skipUnless(Path("/bin/bash").is_file(), "Bash is needed for Unix runner checks")
class UnixRunnerTests(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_commercial_unix_lpd_trust_file_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U29_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                fixture = target.parent / "hosts.lpd"
                target.write_text(source.read_text().replace("/etc/hosts.lpd", str(fixture)), encoding="utf-8")
                for mode, uid, gid, expected in (
                    (None, 0, 0, "GOOD"),
                    ("link", 0, 0, "MANUAL"),
                    (0o600, 0, 100, "GOOD"),
                    (0o400, 0, 0, "GOOD"),
                    (0o401, 0, 0, "VULNERABLE"),
                    (0o600, 100, 0, "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, mode=mode, uid=uid, gid=gid):
                        if mode == "link":
                            fixture.symlink_to(fixture.parent / "missing")
                        elif mode is not None:
                            fixture.write_text("private-printer-host.example\n", encoding="utf-8")
                            os.chown(fixture, uid, gid)
                            fixture.chmod(mode)
                        run = subprocess.run(
                            ["/bin/bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        self.assertNotIn("private-printer-host.example", run.stdout)
                        if mode is not None:
                            fixture.unlink()

    def test_commercial_unix_access_control_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            bindir = workspace / "bin"
            bindir.mkdir()
            for program, valid_args in (
                ("lsfilt", '"-v 4 -a"|"-v 6 -a"'),
                ("ipfstat", '"-i"'),
                ("pfctl", '"-sr"'),
            ):
                executable = bindir / program
                executable.write_text(
                    f'#!/bin/sh\ncase "$*" in {valid_args}) ;; *) exit 2;; esac\n'
                    '[ "$FILTER_STATE" != failed ] || exit 1\nprintf "private-filter-expression\\n"\n',
                    encoding="utf-8",
                )
                executable.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U28_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                config.mkdir()
                (config / "hosts.allow").write_text("# empty\n", encoding="utf-8")
                (config / "hosts.deny").write_text("ALL: private-deny-rule\n", encoding="utf-8")
                target.write_text(source.read_text().replace("/etc/", f"{config}/"), encoding="utf-8")
                for state, evidence in (("available", "출력 1줄"), ("failed", "조회 불가")):
                    with self.subTest(platform=platform, state=state):
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}",
                                 "UNIX_RUNALL_MODE": "1", "FILTER_STATE": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        self.assertIn("hosts.allow: 주석 제외 0줄", record["command_result"])
                        self.assertIn("hosts.deny: 주석 제외 1줄", record["command_result"])
                        self.assertIn(evidence, record["command_result"])
                        self.assertNotIn("private-deny-rule", run.stdout)
                        self.assertNotIn("private-filter-expression", run.stdout)

    def test_commercial_unix_rpc_registration_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            tools = workspace / "bin"
            tools.mkdir()
            rpcinfo = tools / "rpcinfo"
            rpcinfo.write_text(
                '#!/bin/sh\n[ "$*" = "-p" ] && [ "$RPC_TEST" != failed ] || exit 1\n'
                'printf "program vers proto port service\\n"\n'
                'case "$RPC_TEST" in registered) printf "100000 2 tcp 111 portmapper\\n'
                '100000 2 udp 111 portmapper\\n";; malformed) printf "invalid record\\n";; esac\n',
                encoding="utf-8",
            )
            rpcinfo.chmod(0o755)
            inetadm = tools / "inetadm"
            inetadm.write_text('#!/bin/sh\nprintf "ENABLED STATE FMRI\\n"\n', encoding="utf-8")
            inetadm.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U42_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                (config / "xinetd.d").mkdir(parents=True)
                (config / "inetd.conf").touch()
                target.write_text(source.read_text().replace("/etc/", f"{config}/"), encoding="utf-8")
                for state, legacy, expected, registrations in (
                    ("empty", False, "GOOD", "0"),
                    ("empty", True, "MANUAL", "0"),
                    ("registered", False, "MANUAL", "1"),
                    ("failed", False, "MANUAL", "조회 불가"),
                    ("malformed", False, "MANUAL", "조회 불가"),
                ):
                    with self.subTest(platform=platform, state=state, legacy=legacy):
                        (config / "inetd.conf").write_text(
                            "rpc.cmsd/2-4 dgram rpc/udp wait root /usr/dt/bin/rpc.cmsd rpc.cmsd\n" if legacy else "",
                            encoding="utf-8",
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                                 "UNIX_RUNALL_MODE": "1", "RPC_TEST": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        self.assertIn(f"프로그램 종류 {registrations}", record["command_result"])
                        self.assertNotIn("100000", record["command_result"])

    def test_commercial_unix_automount_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            bindir = workspace / "bin"
            bindir.mkdir()
            for name, body in (
                ("ps", 'printf "COMMAND\\n%s\\n" "$AUTO_TEST_PROCESS"'),
                ("lssrc", '[ "$*" = "-s automountd" ] && [ "$AUTO_TEST_STATE" != failed ] || exit 1\n'
                 'printf "automountd autofs %s\\n" "$AUTO_TEST_STATE"'),
                ("svcs", '[ "$*" = "-H -o state svc:/system/filesystem/autofs:default" ] && '
                 '[ "$AUTO_TEST_STATE" != failed ] || exit 1\nprintf "%s\\n" "$AUTO_TEST_STATE"'),
            ):
                command = bindir / name
                command.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                command.chmod(0o755)
            for platform, inactive, active in (
                ("AIX", "inoperative", "active"), ("HP-UX", "0", "1"), ("Solaris", "disabled", "online"),
            ):
                source = ROOT / "01.Unix서버" / platform / "U41_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                (config / "rc.config.d").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/", f"{config}/"), encoding="utf-8")
                table_name, table_entry = {
                    "AIX": ("filesystems", "vfs = autofs\n"),
                    "HP-UX": ("fstab", "auto_fixture /fixture autofs defaults 0 0\n"),
                    "Solaris": ("vfstab", "auto_fixture - /fixture autofs - yes -\n"),
                }[platform]
                for state, process, declared, expected in (
                    (inactive, "init", False, "GOOD"),
                    (active, "automountd", False, "VULNERABLE"),
                    (inactive, "init", True, "MANUAL"),
                    (inactive, "table", False, "MANUAL"),
                    (active, "init", False, "MANUAL" if platform == "HP-UX" else "VULNERABLE"),
                    ("failed", "init", False, "MANUAL"),
                ):
                    with self.subTest(platform=platform, state=state, declared=declared):
                        (config / "rc.config.d" / "nfsconf").write_text(f"AUTOMOUNT={state}\n", encoding="utf-8")
                        (config / "auto_master").write_text("/fixture auto_example\n" if declared else "# none\n",
                                                            encoding="utf-8")
                        (config / table_name).write_text(table_entry if process == "table" else "# none\n",
                                                         encoding="utf-8")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PATH": f"{bindir}:{os.environ['PATH']}",
                                 "AUTO_TEST_STATE": state, "AUTO_TEST_PROCESS": "init" if process == "table" else process},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for permission fixtures")
    def test_commercial_unix_nfs_access_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            bindir = workspace / "bin"
            bindir.mkdir()
            share = bindir / "share"
            share.write_text('#!/bin/sh\n[ "$*" = "-F nfs" ] || exit 2\nprintf "/private/runtime-share\\n"\n',
                             encoding="utf-8")
            share.chmod(0o755)
            exportfs = bindir / "exportfs"
            exportfs.write_text('#!/bin/sh\n[ "$#" -eq 0 ] || exit 2\nprintf "/private/runtime-share\\n"\n',
                                encoding="utf-8")
            exportfs.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U40_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                fixture = target.parent / "etc"
                (fixture / "dfs").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/", f"{fixture}/"), encoding="utf-8")
                config = fixture / ("dfs/dfstab" if platform == "Solaris" else "exports")
                (fixture / "xtab").write_text("/private/runtime-share\n", encoding="utf-8")
                cases = ((None, None, "MANUAL"), (0o644, None, "MANUAL"), (0o664, None, "VULNERABLE"))
                if platform == "Solaris":
                    cases += ((0o644, 0o664, "VULNERABLE"),)
                for mode, table_mode, expected in cases:
                    with self.subTest(platform=platform, mode=mode, table_mode=table_mode):
                        if mode is not None:
                            config.write_text("/private/config-share host.example\n", encoding="utf-8")
                            config.chmod(mode)
                        if table_mode is not None:
                            table = fixture / "dfs" / "sharetab"
                            table.touch()
                            table.chmod(table_mode)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PATH": f"{bindir}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        self.assertIn("실행 공유 1건", record["command_result"])
                        self.assertNotIn("/private/config-share", run.stdout)
                        self.assertNotIn("/private/runtime-share", run.stdout)

    def test_aix_and_hpux_logging_preserve_only_policy_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for program, body in (
                ("ps", '#!/bin/sh\n[ "$*" = "-e -o comm" ] || exit 1\n'
                 '[ "$LOG_TEST_STATE" != failed ] || exit 1\nprintf "COMMAND\\nsyslogd\\n"\n'),
                ("lssrc", '#!/bin/sh\n[ "$*" = "-s syslogd" ] || exit 1\n'
                 '[ "$LOG_TEST_STATE" != failed ] || exit 1\nprintf "syslogd ras active\\n"\n'),
            ):
                executable = commands / program
                executable.write_text(body, encoding="utf-8")
                executable.chmod(0o755)
            (workspace / "etc").mkdir()
            (workspace / "adm" / "syslog").mkdir(parents=True)
            (workspace / "etc" / "syslog.conf").write_text("*.* /private-endpoint\n", encoding="utf-8")
            (workspace / "adm" / "syslog" / "syslog.log").write_text("private-log-message\n", encoding="utf-8")
            for platform in ("AIX", "HP-UX"):
                source = ROOT / "01.Unix서버" / platform / "U66_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", f"{workspace}/etc")
                                  .replace("/var/adm", f"{workspace}/adm"), encoding="utf-8")
                for state, expected_detail in (("failed", "조회 불가"), ("active", "프로세스 1개")):
                    with self.subTest(platform=platform, state=state):
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PATH": f"{commands}:{os.environ['PATH']}",
                                 "LOG_TEST_STATE": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        self.assertIn(expected_detail, record["command_result"])
                        self.assertIn("비어 있지 않은 표준 로그 파일 1개", record["command_result"])
                        self.assertNotIn("private-endpoint", run.stdout)
                        self.assertNotIn("private-log-message", run.stdout)

    def test_solaris_logging_does_not_infer_policy_from_service_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            source = ROOT / "01.Unix서버" / "Solaris" / "U66_check.sh"
            target = workspace / source.relative_to(ROOT)
            target.parent.mkdir(parents=True)
            (workspace / "etc").mkdir()
            (workspace / "log").mkdir()
            (workspace / "etc" / "rsyslog.conf").write_text("*.* /log/private-destination\n")
            (workspace / "log" / "messages").write_text("private-event-content\n")
            target.write_text(source.read_text().replace("/etc", f"{workspace}/etc")
                              .replace("/var/log", f"{workspace}/log")
                              .replace("/var/adm", f"{workspace}/adm"), encoding="utf-8")
            svcs = workspace / "svcs"
            svcs.write_text(
                '#!/bin/sh\n[ "$*" = "-H -o state,fmri svc:/system/system-log" ] || exit 2\n'
                '[ "$SMF_TEST_STATE" != failed ] || exit 1\n'
                'printf "disabled svc:/system/system-log:default\\n%s svc:/system/system-log:rsyslog\\n" '
                '"$SMF_TEST_STATE"\n', encoding="utf-8",
            )
            svcs.chmod(0o755)
            for state, expected_detail in (("failed", "조회 불가"), ("disabled", "비활성"),
                                           ("online", "online")):
                with self.subTest(state=state):
                    run = subprocess.run(
                        ["/bin/bash", target],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1", "PATH": f"{workspace}:{os.environ['PATH']}",
                             "SMF_TEST_STATE": state},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "MANUAL")
                    self.assertIn(expected_detail, record["command_result"])
                    self.assertIn("주석 제외 설정 줄 1개", record["command_result"])
                    self.assertIn("비어 있지 않은 표준 로그 파일 1개", record["command_result"])
                    self.assertNotIn("private-event-content", run.stdout)
                    self.assertNotIn("private-destination", run.stdout)

    def test_commercial_unix_nfs_server_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            tools = workspace / "bin"
            tools.mkdir()
            for program, body in (
                ("ps", '#!/bin/sh\nprintf "COMMAND\\nrpcbind\\n"\n'),
                ("lssrc", '#!/bin/sh\n[ "$*" = "-g nfs" ] || exit 2\n'
                 '[ "$NFS_TEST_STATE" != failed ] || exit 1\n'
                 'printf "Subsystem Group PID Status\\nnfsd nfs %s\\n" "$NFS_TEST_STATE"\n'),
                ("svcs", '#!/bin/sh\n[ "$*" = "-H -o state svc:/network/nfs/server:default" ] || exit 2\n'
                 '[ "$NFS_TEST_STATE" != failed ] || exit 1\nprintf "%s\\n" "$NFS_TEST_STATE"\n'),
            ):
                executable = tools / program
                executable.write_text(body, encoding="utf-8")
                executable.chmod(0o755)
            for platform, inactive, active in (
                ("AIX", "inoperative", "active"),
                ("HP-UX", "0", "1"),
                ("Solaris", "disabled", "online"),
            ):
                source = ROOT / "01.Unix서버" / platform / "U39_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                fixture = target.parent / "etc"
                (fixture / "rc.config.d").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/", f"{fixture}/"), encoding="utf-8")
                (fixture / "dfs").mkdir()
                exports = fixture / ("dfs/dfstab" if platform == "Solaris" else "exports")
                for state, shared, expected in (
                    (inactive, False, "GOOD"),
                    (active, False, "MANUAL"),
                    ("failed", False, "MANUAL"),
                    (inactive, True, "MANUAL"),
                ):
                    with self.subTest(platform=platform, state=state, shared=shared):
                        exports.write_text("/fixture/data\n" if shared else "# disabled\n", encoding="utf-8")
                        (fixture / "rc.config.d" / "nfsconf").write_text(
                            f"NFS_SERVER={state}\n", encoding="utf-8",
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "PATH": f"{tools}:{os.environ['PATH']}",
                                 "UNIX_RUNALL_MODE": "1", "NFS_TEST_STATE": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        self.assertIn("NFS", record["item_name"])

    def test_commercial_unix_nis_and_nisplus(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("ps", '[ "$DAEMON" != failed ] || exit 1; printf "COMMAND\\n%s\\n" "$DAEMON"'),
                ("lssrc", '[ "$1:$2" = "-g:yp" ] || exit 2; printf "ypbind yp %s\\n" "$SRC"'),
                ("svcs", 'printf "%s svc:/network/nis/client:default\\n" "$SMF"'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U43_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                (config / "rc.config.d").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)))
                cases = (
                    ("init", "inoperative", "disabled", "files", 0, "GOOD"),
                    ("rpc.nisd", "inoperative", "disabled", "nisplus", 0, "GOOD"),
                    ("ypbind", "inoperative", "disabled", "files", 0, "VULNERABLE"),
                    ("init", "inoperative", "disabled", "nis", 0, "MANUAL"),
                    ("failed", "inoperative", "disabled", "files", 0, "MANUAL"),
                )
                cases += ({
                    "AIX": ("init", "active", "disabled", "files", 0, "VULNERABLE"),
                    "HP-UX": ("init", "inoperative", "disabled", "files", 1, "MANUAL"),
                    "Solaris": ("init", "inoperative", "online", "files", 0, "VULNERABLE"),
                }[platform],)
                for daemon, src, smf, nss, boot, expected in cases:
                    with self.subTest(platform=platform, daemon=daemon, nss=nss, expected=expected):
                        (config / "nsswitch.conf").write_text(f"passwd: {nss}\n")
                        (config / "rc.config.d" / "namesvrs").write_text(f"NIS_CLIENT={boot}\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "DAEMON": daemon,
                                 "SRC": src, "SMF": smf, "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertIn("NIS", record["item_name"])
                        self.assertEqual(record["final_result"], expected)

    def test_commercial_unix_anonymous_share_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("testparm", 'cat "$2"'),
                ("exportfs", 'printf "/private-export\\n"'),
                ("share", '[ "$1:$2" = "-F:nfs" ] && printf "/private-export\\n"'),
                ("inetadm", 'printf "ENABLED STATE FMRI\\nenabled online svc:/network/ftp:default\\n"'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U35_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                config.mkdir()
                (config / "samba").mkdir()
                (config / "xtab").write_text("/private-export\n")
                target.write_text(source.read_text().replace("/etc", str(config)))
                for guest, ftp, count in (("Yes", "YES", 1), ("No", "NO", 0)):
                    with self.subTest(platform=platform, guest=guest):
                        (config / "vsftpd.conf").write_text(f"anonymous_enable={ftp}\n")
                        (config / "samba" / "smb.conf").write_text(f"[private-fixture]\n guest ok = {guest}\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        self.assertIn(f"vsftpd 익명 허용 선언 {count}건", run.stdout)
                        self.assertIn(f"Samba 게스트 허용 {count}건", run.stdout)
                        self.assertIn("NFS 실행 목록 1건", run.stdout)
                        if platform == "Solaris":
                            self.assertIn("Solaris SMF FTP 활성 등록 1건", run.stdout)
                        self.assertNotIn("private-fixture", run.stdout)
                        self.assertNotIn("private-export", run.stdout)

    def test_commercial_unix_dns_update_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            checker = commands / "named-checkconf"
            checker.write_text(
                '#!/bin/sh\n[ "$1:$2:$3" = "-c:-p:-x" ] || exit 2\n'
                'cat "$4"\n[ "$FAIL_SYNTAX" = no ]\n'
            )
            checker.chmod(0o755)
            config = workspace / "named update.conf"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U51_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                shutil.copy(source, target)
                for zone_type, declaration, fail, evidence in (
                    ("primary", "allow-update {\n any;\n };", "no", "주 영역 전체 허용 1개"),
                    ("primary", "update-policy local;", "no", "키 정책 1개"),
                    ("secondary", "allow-update-forwarding {\n any;\n };", "no", "보조 영역 전달 허용 1개"),
                    ("primary", "allow-update {\n any;\n };", "yes", "BIND 설정 파싱 또는 적용 정책 조회 불가"),
                ):
                    with self.subTest(platform=platform, declaration=declaration, fail=fail):
                        config.write_text(
                            f'zone "private-zone.test" {{\n type {zone_type};\n {declaration}\n}};\n'
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "FAIL_SYNTAX": fail,
                                 "CIIP_BIND_CONFIG": str(config), "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        self.assertIn(evidence, run.stdout)
                        self.assertNotIn("private-zone", run.stdout)

    def test_commercial_unix_dns_transfer_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            checker = commands / "named-checkconf"
            checker.write_text(
                '#!/bin/sh\n[ "$1:$2:$3" = "-c:-p:-x" ] || exit 2\n'
                'cat "$4"\n[ "$FAIL_SYNTAX" = no ]\n'
            )
            checker.chmod(0o755)
            config = workspace / "named config.conf"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U50_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                shutil.copy(source, target)
                for directive, acl, fail, expected in (
                    ("allow-transfer", "none", "no", "GOOD"),
                    ("allow-transfer", "any", "no", "VULNERABLE"),
                    ("allow-transfer port 53", "any", "no", "MANUAL"),
                    ("allow-transfer", "any", "yes", "MANUAL"),
                ):
                    with self.subTest(platform=platform, directive=directive, acl=acl, fail=fail):
                        config.write_text(
                            'zone "private-zone.test" {\n type primary;\n'
                            f' {directive} {{\n {acl};\n }};\n}};\n'
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "FAIL_SYNTAX": fail,
                                 "CIIP_BIND_CONFIG": str(config), "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        self.assertNotIn("private-zone", run.stdout)

    def test_commercial_unix_dns_patch_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("named", '[ "$READABLE" = yes ] || exit 1; printf "BIND 9.18.33-1~vendor (private-build)\\n"'),
                ("ps", '[ "$READABLE" = yes ] || exit 1; printf "COMMAND\\n/usr/sbin/named\\n"'),
                ("lslpp", '[ "$READABLE" = yes ] || exit 1; printf "/repo:bind.rte:7.3.3.1::C:F\\n"'),
                ("swlist", '[ "$READABLE" = yes ] || exit 1; printf "Bind B.11.31.02 private-description\\n"'),
                ("lssrc", '[ "$READABLE" = yes ] || exit 1; printf "named tcpip inoperative\\n"'),
                ("svcs", '[ "$READABLE" = yes ] || exit 1; '
                 'printf "online svc:/network/dns/server:default\\n"'),
                ("pkg", '[ "$READABLE" = yes ] || exit 1; '
                 'printf "service/network/dns/bind 9.18.33-11.4.1 i--\\n"'),
            ):
                executable = commands / name
                executable.write_text(f"#!/bin/sh\n{body}\n")
                executable.chmod(0o755)
            for platform, expected in (
                ("AIX", "bind.rte=7.3.3.1"),
                ("HP-UX", "Bind=B.11.31.02"),
                ("Solaris", "service/network/dns/bind=9.18.33-11.4.1"),
            ):
                source = ROOT / "01.Unix서버" / platform / "U49_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                shutil.copy(source, target)
                for readable in ("yes", "no"):
                    with self.subTest(platform=platform, readable=readable):
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "READABLE": readable,
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        if readable == "yes":
                            self.assertIn(expected, run.stdout)
                            self.assertIn("named=9.18.33-1~vendor", run.stdout)
                            self.assertIn("실행 중인 named 1개", run.stdout)
                            if platform == "AIX":
                                self.assertIn("named SRC inoperative", run.stdout)
                            if platform == "Solaris":
                                self.assertIn("DNS 서버 SMF 활성 상태 1건", run.stdout)
                        else:
                            self.assertIn("공급사 BIND 패키지 조회 불가", run.stdout)
                            self.assertIn("named 실행 목록 조회 불가", run.stdout)
                        self.assertNotIn("private-", run.stdout)

    def test_commercial_unix_smtp_command_restrictions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("postconf", 'case "$1:$2" in '
                 '-h:disable_vrfy_command) printf "%s\\n" "$VRFY";; '
                 '-P:) printf "submission/inet/disable_vrfy_command = no\\n";; '
                 '*) exit 1;; esac'),
                ("exim", 'case "$2" in '
                 'acl_smtp_expn) printf "acl_smtp_expn = private-acl\\n";; '
                 'acl_smtp_vrfy) printf "acl_smtp_vrfy =\\n";; '
                 '*) exit 1;; esac'),
            ):
                executable = commands / name
                executable.write_text(f"#!/bin/sh\n{body}\n")
                executable.chmod(0o755)
            config = workspace / "etc"
            (config / "mail").mkdir(parents=True)
            sendmail = config / "mail" / "sendmail.cf"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U48_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)))
                for options, vrfy, evidence in (
                    ("O PrivacyOptions=noexpn", "no", "noexpn=1, novrfy=0"),
                    ("Opgoaway", "yes", "noexpn=1, novrfy=1"),
                    ("O PrivacyOptions=noexpn # novrfy", "yes", "해석 불가"),
                ):
                    with self.subTest(platform=platform, options=options):
                        sendmail.write_text(options + "\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "VRFY": vrfy,
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], "MANUAL")
                        self.assertIn(f"disable_vrfy_command={vrfy}", run.stdout)
                        self.assertIn("서비스별 VRFY 재정의 1건", run.stdout)
                        self.assertIn("Exim acl_smtp_expn 설정됨", run.stdout)
                        self.assertIn("Exim acl_smtp_vrfy 미설정", run.stdout)
                        self.assertIn(f"Sendmail {evidence}", run.stdout)
                        self.assertNotIn("private-acl", run.stdout)

    def test_commercial_unix_mail_relay_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("postconf", 'case "$1:$2" in '
                 '-h:smtpd_relay_restrictions) printf "%s\\n" "$RULES";; '
                 '-h:smtpd_recipient_restrictions) printf "\\n";; '
                 '-P:) printf "submission/inet/smtpd_relay_restrictions = private-value\\n";; '
                 '*) exit 1;; esac'),
                ("exim", 'printf "acl_smtp_rcpt = private-acl\\n"'),
            ):
                executable = commands / name
                executable.write_text(f"#!/bin/sh\n{body}\n")
                executable.chmod(0o755)
            config = workspace / "etc"
            (config / "mail").mkdir(parents=True)
            (config / "mail" / "sendmail.cf").write_text(
                "# Kaccess hash /private-comment\nKaccess hash /private-path\nScheck_rcpt\n"
            )
            (config / "mail" / "access.db").touch()
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U47_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)))
                for rules, count, early in (
                    ("permit_mynetworks", 0, 0),
                    ("permit_mynetworks, reject_unauth_destination", 1, 0),
                    ("permit, reject_unauth_destination", 1, 1),
                ):
                    with self.subTest(platform=platform, rules=rules):
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "RULES": rules,
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        result, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(result["final_result"], "MANUAL")
                        self.assertIn(f"smtpd_relay_restrictions 비인가 목적지 제한 {count}건", run.stdout)
                        self.assertIn(f"제한 앞 무조건 허용 {early}건", run.stdout)
                        self.assertIn("서비스별 릴레이 관련 재정의 1건", run.stdout)
                        self.assertIn("Exim SMTP 수신자 ACL 설정됨", run.stdout)
                        self.assertIn("Sendmail 접근 맵 선언 1건", run.stdout)
                        self.assertNotIn("private-", run.stdout)

    def test_commercial_unix_mail_queue_restrictions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            config = workspace / "etc"
            (config / "mail").mkdir(parents=True)
            binaries = workspace / "usr"
            (binaries / "sbin").mkdir(parents=True)
            sendmail = config / "mail" / "sendmail.cf"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U46_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)).replace("/usr", str(binaries)))
                cases = (
                    ("", "", 0, "MANUAL"),
                    ("O PrivacyOptions=authwarnings,restrictqrun", "", 0, "GOOD"),
                    ("O PrivacyOptions=authwarnings # restrictqrun", "", 0, "MANUAL"),
                    ("O PrivacyOptions=authwarnings", "", 0, "VULNERABLE"),
                    ("Oprestrictqrun", "", 0, "GOOD"),
                    ("O PrivacyOptions=restrictqrun\nO PrivacyOptions=authwarnings", "", 0, "MANUAL"),
                    ("", "postsuper", 0o755, "MANUAL"),
                    ("", "postsuper", 0o750, "GOOD"),
                    ("", "exiqgrep", 0o755, "VULNERABLE"),
                )
                for options, name, mode, expected in cases:
                    with self.subTest(platform=platform, options=options, name=name, mode=mode):
                        sendmail.unlink(missing_ok=True)
                        for tool in (binaries / "sbin").iterdir():
                            tool.unlink()
                        if options:
                            sendmail.write_text(options + "\n")
                        if name:
                            tool = binaries / "sbin" / name
                            tool.touch()
                            tool.chmod(mode)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"}, capture_output=True,
                            text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("setfacl"), "root and setfacl required")
    def test_commercial_unix_trust_queue_and_ftp_extended_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            config, binaries = workspace / "etc", workspace / "usr"
            config.mkdir()
            (binaries / "sbin").mkdir(parents=True)
            (config / "passwd").write_text(f"root:x:0:0:root:{workspace}:/bin/sh\n")
            for check, file, acl, mode, expected, evidence in (
                (27, config / "hosts.equiv", "u:65534:r--,m::---", 0o600, "MANUAL", "확인 불가 1건"),
                (46, binaries / "sbin" / "exiqgrep", "u:65534:r--", 0o755, "VULNERABLE", "기준 미충족 1건"),
                (56, config / "ftpusers", "u:65534:r--", 0o640, "MANUAL", "확장 권한 또는 조회 상태"),
            ):
                file.touch()
                file.chmod(mode)
                subprocess.run(["setfacl", "-m", acl, file], check=True, capture_output=True)
                file.chmod(mode)
                for platform in ("AIX", "HP-UX", "Solaris"):
                    with self.subTest(platform=platform, check=check):
                        source = ROOT / "01.Unix서버" / platform / f"U{check}_check.sh"
                        target = workspace / source.relative_to(ROOT)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        if check == 27:
                            listing = source.read_text().replace("/etc/", f"{config}/")
                        else:
                            listing = source.read_text().replace("/etc", str(config)).replace("/usr", str(binaries))
                        target.write_text(listing)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "CIIP_R_COMMAND_SERVICE_STATE": "ACTIVE"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertIn(evidence, report["command_result"])

    def test_commercial_unix_mail_version_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("lslpp", 'printf "#Path:Fileset:Level:State\\n/usr/lib/objrepos:bos.net.tcp.sendmail:7.3.2.1:COMMITTED\\n"'),
                ("swlist", 'printf "Sendmail B.11.31.01 Mail transport agent\\n"'),
                ("pkg", 'printf "service/network/smtp/sendmail 8.18.1-11.4.1 i--\\n"'),
                ("postconf", 'printf "3.9.1\\n"'),
                ("ps", 'printf "COMMAND\\npostfix/master\\n"'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            packages = {
                "AIX": ("bos.net.tcp.sendmail", "7.3.2.1"),
                "HP-UX": ("Sendmail", "B.11.31.01"),
                "Solaris": ("service/network/smtp/sendmail", "8.18.1-11.4.1"),
            }
            approval = workspace / "approved"
            for platform, (package, version) in packages.items():
                source = ROOT / "01.Unix서버" / platform / "U45_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                shutil.copy(source, target)
                for approved, expected in (
                    ("", "MANUAL"),
                    (f"{platform}:{package}={version}", "MANUAL"),
                    (f"{platform}:{package}=0.0", "VULNERABLE"),
                    ("invalid", "MANUAL"),
                ):
                    with self.subTest(platform=platform, approved=approved):
                        approval.write_text(approved + "\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_UNIX_APPROVED_MTA_VERSIONS": str(approval),
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertIn(f"{package}={version}", run.stdout)
                        self.assertIn("Postfix=3.9.1", run.stdout)

    def test_unix_log_permissions_check_every_file(self):
        if os.geteuid() != 0:
            self.skipTest("Real root ownership fixtures require UID 0")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris", "Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / "U67_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/var/", f"{workspace}/var/"))
                logs = workspace / "var/log"
                nested = logs / "rotated"
                nested.mkdir(parents=True)
                entry = nested / "private file\narchive"
                cases = [
                    (None, 0, False, "MANUAL"), (0o644, 0, False, "GOOD"),
                    (0o600, 0, False, "GOOD"), (0o611, 0, False, "VULNERABLE"),
                    (0o2644, 0, False, "VULNERABLE"), (0o664, 0, False, "VULNERABLE"),
                    (0o644, 65534, False, "VULNERABLE"), (0o644, 0, True, "MANUAL"),
                ]
                if shutil.which("setfacl"):
                    cases.extend(((0o640, 0, False, "MANUAL"), (0o670, 0, False, "VULNERABLE")))
                for mode, owner, link, expected in cases:
                    with self.subTest(platform=platform, mode=mode, owner=owner, link=link):
                        entry.unlink(missing_ok=True)
                        if link:
                            entry.symlink_to(nested / "missing")
                        elif mode is not None:
                            entry.write_text("private content")
                            os.chown(entry, owner, 0)
                            entry.chmod(mode)
                            if mode in (0o640, 0o670):
                                subprocess.run(
                                    ["setfacl", "-m", "u:65534:r--,m::" + ("r--" if mode == 0o640 else "rwx"), entry],
                                    check=True, capture_output=True,
                                )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertNotIn("private", run.stdout)
                shutil.rmtree(workspace / "var")

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is required for linked log ownership fixtures")
    def test_linux_log_links_report_confirmed_file_violations(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            logs = workspace / "logs"
            logs.mkdir()
            entry = logs / "linked.log"
            outside = workspace / "separate"
            outside.mkdir()
            target = outside / "private log"
            target.touch()
            fifo = outside / "fifo"
            os.mkfifo(fifo, 0o666)
            for destination, uid, mode, expected in (
                (target, 0, 0o640, "MANUAL"),
                (target, 0, 0o660, "VULNERABLE"),
                (target, 65534, 0o640, "VULNERABLE"),
                (outside, 0, 0o660, "MANUAL"),
                (fifo, 0, 0o660, "MANUAL"),
                (outside / "missing", 0, 0o660, "MANUAL"),
            ):
                with self.subTest(destination=destination.name, uid=uid, mode=mode):
                    entry.unlink(missing_ok=True)
                    entry.symlink_to(destination)
                    os.chown(target, uid, 0)
                    target.chmod(mode)
                    result = subprocess.check_output(
                        ["bash", "-eu", "-c", 'source "$1"; audit_unix_log_permissions "$2"; '
                         'printf "%s" "$diagnosis_result"',
                         "bash", ROOT / "lib/unix_log_permissions.sh", logs],
                        text=True, timeout=10,
                    )
                    self.assertEqual(result, expected)

    def test_hpux_log_permissions_with_legacy_find(self):
        if os.geteuid() != 0:
            self.skipTest("Real root ownership fixtures require UID 0")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            commands = workspace / "bin"
            commands.mkdir()
            (commands / "uname").write_text("#!/bin/sh\nprintf 'HP-UX\\n'\n")
            (commands / "find").write_text(
                '#!/bin/sh\n[ "$1" != -H ] || exit 1\nexec /usr/bin/find "$@"\n'
            )
            for program in commands.iterdir():
                program.chmod(0o755)
            logs = workspace / "logs"
            logs.mkdir()
            entry = logs / "active log"
            entry.touch()
            root = workspace / "log"
            root.symlink_to(logs, target_is_directory=True)
            separate = workspace / "syslog"
            separate.symlink_to(entry)
            env = {**os.environ, "PATH": f"{commands}:{os.environ['PATH']}"}
            for mode, extra, expected in (
                (0o640, [], "GOOD"),
                (0o640, [separate], "MANUAL"),
                (0o666, [separate], "VULNERABLE"),
            ):
                with self.subTest(mode=mode, extra=extra):
                    entry.chmod(mode)
                    result = subprocess.check_output(
                        ["/bin/bash", "-c",
                         'source "$1"; shift; audit_unix_log_permissions "$@"; printf "%s" "$diagnosis_result"',
                         "u67", ROOT / "lib/unix_log_permissions.sh", root, *extra],
                        env=env, text=True, timeout=10,
                    )
                    self.assertEqual(result, expected)

    def test_commercial_unix_time_sync_reports_live_peer_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            commands = workspace / "bin"
            commands.mkdir()
            ntpq = commands / "ntpq"
            ntpq.write_text(
                '#!/bin/sh\n[ "$*" = "-pn 127.0.0.1" ] || exit 2\n'
                '[ "$PEERS" != unavailable ] || exit 1\nprintf "%s\\n" "$PEERS"\n'
            )
            ntpq.chmod(0o755)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            config = workspace / "ntp.conf"
            config.write_text("  server private.example.net\n# pool ignored\n")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U65_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config_path = "/etc/inet/ntp.conf" if platform == "Solaris" else "/etc/ntp.conf"
                target.write_text(source.read_text().replace(config_path, str(config)))
                for peers, evidence in (
                    ("*192.0.2.1 .GPS. 1 u 1 64 377 0.2 0.1 0.3", "선택된 피어 1개"),
                    ("+192.0.2.1 .GPS. 1 u 1 64 377 0.2 0.1 0.3", "선택된 피어 0개"),
                    ("*127.127.1.0 .LOCL. 5 l 1 64 377 0.0 0.0 0.0", "선택된 피어 0개"),
                    ("unavailable", "피어 조회 불가"),
                ):
                    with self.subTest(platform=platform, peers=peers):
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PEERS": peers,
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], "MANUAL")
                        self.assertIn("직접 소스 선언 1개", report["command_result"])
                        self.assertIn(evidence, report["command_result"])
                        self.assertNotIn("private.example.net", run.stdout)

    def test_commercial_unix_patch_inventory_requires_policy_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            commands = Path(temporary)
            for name, arguments, evidence in (
                ("oslevel", "-s", "7200-05-09-0000"),
                ("instfix", "-i", "All filesets for synthetic-fix were found."),
                ("emgr", "-l", "synthetic-ifix"),
                ("swlist", "-l patch", "PHSS_12345 applied"),
                ("pkg", "list -v entire", "pkg://solaris/entire@11.4 synthetic"),
            ):
                executable = commands / name
                executable.write_text(
                    f'#!/bin/sh\n[ "$FAIL_PATCH_QUERY" = 0 ] || exit 2\n'
                    f'case "$*" in "{arguments}") printf "%s\\n" "{evidence}" ;;\n'
                    '  "history -n 20") printf "%s\\n" "synthetic-update Succeeded" ;;\n'
                    '  *) exit 1 ;;\nesac\n'
                )
                executable.chmod(0o755)
            for platform, evidence in (
                ("AIX", ("7200-05-09-0000", "synthetic-fix", "synthetic-ifix")),
                ("HP-UX", ("PHSS_12345",)),
                ("Solaris", ("pkg://solaris/entire@11.4", "synthetic-update")),
            ):
                script = ROOT / "01.Unix서버" / platform / "U64_check.sh"
                for failed in (False, True):
                    with self.subTest(platform=platform, failed=failed):
                        run = subprocess.run(
                            ["/bin/bash", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "FAIL_PATCH_QUERY": str(int(failed)),
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], "MANUAL")
                        for value in evidence:
                            if failed:
                                self.assertNotIn(value, report["command_result"])
                            else:
                                self.assertIn(value, report["command_result"])
                        if failed:
                            self.assertIn("조회 불가", report["command_result"])

    def test_unix_sudoers_permissions_match_guideline(self):
        if os.geteuid() != 0:
            self.skipTest("Real root ownership fixtures require UID 0")
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            sudoers = workspace / "sudoers"
            for platform in ("AIX", "HP-UX", "Solaris", "Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / "U63_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/sudoers", str(sudoers)))
                for mode, uid, expected in (
                    (0o640, 0, "GOOD"), (0o440, 0, "GOOD"),
                    (0o604, 0, "VULNERABLE"), (0o4640, 0, "VULNERABLE"),
                    (0o640, 65534, "VULNERABLE"), (None, 0, "MANUAL"),
                ):
                    with self.subTest(platform=platform, mode=mode, uid=uid):
                        sudoers.unlink(missing_ok=True)
                        if mode is not None:
                            sudoers.write_text("# private-fixture\n%wheel ALL=(ALL) ALL\n")
                            os.chown(sudoers, uid, 0)
                            sudoers.chmod(mode)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertNotIn("private-fixture", run.stdout)

    def test_commercial_unix_login_banner_uses_effective_ssh_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("sshd", '[ "$1:$2" = "-T:-f" ] || exit 1; printf "banner %s\\n" "$BANNER"'),
                ("ps", 'printf "COMMAND\\n%s\\n" "$DAEMON"'),
                ("netstat", 'printf "Proto Recv-Q Send-Q Local Address Foreign Address State\\n"'),
            ):
                executable = commands / name
                executable.write_text(f"#!/bin/sh\n{body}\n")
                executable.chmod(0o755)
            etc = workspace / "etc"
            (etc / "ssh").mkdir(parents=True)
            warning = workspace / "private warning.txt"
            warning.write_text("Warning: private-message\n")
            normal = workspace / "private normal.txt"
            normal.write_text("System access portal\n")
            for file in ("issue", "issue.net", "motd"):
                (etc / file).write_text("Unauthorized use prohibited: private-console\n")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U62_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                for banner, extra, daemon, expected in (
                    (warning, "", "init", "GOOD"),
                    (normal, "", "init", "MANUAL"),
                    ("none", "", "init", "MANUAL"),
                    (warning, "Match User private-user\n Banner none\n", "init", "MANUAL"),
                    (warning, "Include /private-include.conf\n", "init", "MANUAL"),
                    (warning, "", "/usr/sbin/named", "MANUAL"),
                ):
                    with self.subTest(platform=platform, banner=banner, extra=extra, daemon=daemon):
                        (etc / "ssh" / "sshd_config").write_text(f"Banner {banner}\n{extra}")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "BANNER": str(banner),
                                 "DAEMON": daemon, "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertNotIn("private", run.stdout)
                        if extra:
                            self.assertIn("SSH Include·Match 적용 범위 확인 필요", run.stdout)

    def test_unix_snmp_acl_evidence_distinguishes_sources_and_listeners(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            linux_platforms = ("Debian", "RedHat") if sys.platform.startswith("linux") and os.geteuid() == 0 else ()
            for platform in ("AIX", "HP-UX", "Solaris") + linux_platforms:
                source = ROOT / "01.Unix서버" / platform / "U61_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                etc = target.parent / "etc"
                (etc / "snmp").mkdir(parents=True)
                (etc / "snmp" / "snmpd.conf").write_text(
                    "agentAddress udp:127.0.0.1:161,udp6:[::]:161\n"
                    "rocommunity synthetic-ro 192.0.2.10\n"
                    "com2sec -Cn synthetic-context synthetic-name default synthetic-secret\n"
                    "rouser synthetic-user priv\nview synthetic-view included .1\n"
                    "access synthetic-group \"\" usm priv exact synthetic-view none none\n"
                    "includeFile /synthetic-path\n"
                )
                if platform == "AIX":
                    (etc / "snmpdv3.conf").write_text(
                        "COMMUNITY synthetic-key synthetic-key noAuthNoPriv 0.0.0.0 0.0.0.0 -\n"
                        "COMMUNITY synthetic-key2 synthetic-key2 noAuthNoPriv 192.0.2.33 255.255.255.255 -\n"
                        "VACM_ACCESS synthetic-group - USM priv exact synthetic-view - - -\n"
                    )
                if platform == "HP-UX":
                    (etc / "SnmpAgent.d").mkdir()
                    (etc / "SnmpAgent.d" / "snmpd.conf").write_text(
                        "get-community-name: synthetic-key IP: 192.0.2.33 VIEW: synthetic-view\n"
                        "set-community-name: synthetic-key2\n"
                    )
                target.write_text(source.read_text().replace("/etc", str(etc)))
                with self.subTest(platform=platform):
                    run = subprocess.run(
                        ["/bin/bash", target],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "MANUAL")
                    self.assertIn("원본 전체 허용 후보 1건, 별도 원본 지정 1건", run.stdout)
                    self.assertIn("루프백 1건, 전체 주소 1건", run.stdout)
                    self.assertIn("뷰 1건, 접근 규칙 1건", run.stdout)
                    if platform in ("AIX", "HP-UX"):
                        self.assertIn(f"{platform} 원본 전체 허용 후보 1건, 별도 원본 지정 1건", run.stdout)
                    self.assertNotIn("synthetic", run.stdout)
                    self.assertNotIn("192.0.2.", run.stdout)

    def test_commercial_unix_snmp_community_complexity_is_redacted(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform, relative, directive in (
                ("AIX", "snmpdv3.conf", "COMMUNITY"),
                ("HP-UX", "SnmpAgent.d/snmpd.conf", "get-community-name:"),
                ("Solaris", "net-snmp/snmp/snmpd.conf", "rocommunity"),
            ):
                source = ROOT / "01.Unix서버" / platform / "U60_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                etc = target.parent / "etc"
                config = etc / relative
                config.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                cases = (
                    ("publicAx12", "", "GOOD"),
                    ("Ax12!zR8", "", "GOOD"),
                    ("Ax1234567", "", "VULNERABLE"),
                    ("Ax12!zR", "", "VULNERABLE"),
                    ("private", "", "VULNERABLE"),
                    ('"quoted-value"', "", "MANUAL"),
                    ("publicAx12", "rouser synthetic-user priv", "MANUAL"),
                    ("publicAx12", "includeFile /synthetic-path", "MANUAL"),
                )
                for community, extra, expected in cases:
                    with self.subTest(platform=platform, expected=expected, extra=extra):
                        config.write_text(f"# {directive} public\n{directive} {community} synthetic-field\n")
                        net = etc / "snmp" / "snmpd.conf"
                        net.parent.mkdir(exist_ok=True)
                        net.write_text(extra + "\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        evidence = report["command_result"] + report["inspection"]["summary"]
                        self.assertNotIn(community.strip('"'), evidence)
                        self.assertNotIn("synthetic-user", run.stdout)
                        self.assertNotIn("synthetic-field", run.stdout)

    def test_commercial_unix_snmp_version_evidence_excludes_secrets(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform, native, contents, evidence in (
                ("AIX", "snmpdv3.conf",
                 "COMMUNITY private-community private-name\nUSM_USER private-user private-key\n"
                 "VACM_GROUP private-group USM private-user -\nVACM_GROUP private-group SNMPv2c private-name -\n",
                 "AIX community 선언 1건, v1·v2c 그룹 1건, USM 그룹 1건, USM 사용자 선언 1건"),
                ("HP-UX", "SnmpAgent.d/snmpd.conf",
                 "get-community-name: private-community\nset-community-name: private-write\n",
                 "HP-UX community 지시자 2건"),
                ("Solaris", "sma/snmp/snmpd.conf",
                 "rocommunity private-community 192.0.2.10\nrouser private-user priv\n",
                 "community 기반 지시자 1건, SNMPv3 접근 지시자 1건"),
            ):
                with self.subTest(platform=platform):
                    source = ROOT / "01.Unix서버" / platform / "U59_check.sh"
                    target = workspace / source.relative_to(ROOT)
                    target.parent.mkdir(parents=True)
                    etc = target.parent / "etc"
                    path = etc / native
                    path.parent.mkdir(parents=True)
                    path.write_text(contents)
                    net = etc / "snmp" / "snmpd.conf"
                    net.parent.mkdir()
                    net.write_text("rouser private-user priv\nincludeFile /private/path\n")
                    target.write_text(source.read_text().replace("/etc", str(etc)))
                    run = subprocess.run(
                        ["/bin/bash", target],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(report["final_result"], "MANUAL")
                    self.assertIn(evidence, run.stdout)
                    self.assertIn("포함 지시자 1건", run.stdout)
                    self.assertNotIn("private", run.stdout)
                    self.assertNotIn("192.0.2.", run.stdout)

    def test_commercial_unix_snmp_service_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("ps", '[ "$DAEMON" != failed ] || exit 1; '
                 'printf "S COMMAND\\nS init\\n%s %s\\n" "$PROC_STATE" "$DAEMON"'),
                ("lssrc", '[ "$1" = "-a" ] || exit 2; '
                 'printf "Subsystem Group PID Status\\nsnmpd tcpip %s\\n" "$SRC"'),
                ("svcs", 'printf "%s svc:/application/management/sma:default\\n" "$SMF"'),
                ("netstat", 'printf "Proto Recv-Q Send-Q Local Address Foreign Address\\n"; '
                 '[ "$PORT" = 0 ] || printf "udp 0 0 127.0.0.1:%s 0.0.0.0:*\\n" "$PORT"'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            etc = workspace / "etc"
            (etc / "rc.config.d").mkdir(parents=True)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U58_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                cases = (
                    ("S", "init", "inoperative", "disabled", 0, 0, "GOOD"),
                    ("S", "/usr/sbin/snmpd", "inoperative", "disabled", 0, 0, "VULNERABLE"),
                    ("Z", "snmpd", "inoperative", "disabled", 0, 0, "GOOD"),
                    ("S", "init", "inoperative", "disabled", 161, 0, "MANUAL"),
                    ("S", "failed", "inoperative", "disabled", 0, 0, "MANUAL"),
                )
                cases += ({
                    "AIX": ("S", "init", "active", "disabled", 0, 0, "VULNERABLE"),
                    "HP-UX": ("S", "init", "inoperative", "disabled", 0, 1, "MANUAL"),
                    "Solaris": ("S", "init", "inoperative", "online", 0, 0, "VULNERABLE"),
                }[platform],)
                for proc_state, daemon, src, smf, port, boot, expected in cases:
                    with self.subTest(platform=platform, daemon=daemon, port=port, expected=expected):
                        (etc / "rc.config.d" / "SnmpMaster").write_text(f"SNMP_MASTER_START={boot}\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PROC_STATE": proc_state,
                                 "DAEMON": daemon, "SRC": src, "SMF": smf, "PORT": str(port),
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    def test_commercial_unix_ftp_root_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            etc = workspace / "etc"
            (etc / "pam.d").mkdir(parents=True)
            userlist = workspace / "private userlist"
            (etc / "ftpusers").write_text("# root\nroot\nprivate-account\n")
            (etc / "pam.d" / "ciipftp").write_text(
                f"auth required pam_listfile.so item=user sense=deny file={etc / 'ftpusers'}\n"
                "auth optional pam_listfile.so item=user sense=deny file=/unused\n"
            )
            (etc / "proftpd.conf").write_text("RootLogin Off\nUseFtpUsers on\n# RootLogin on\n")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U57_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                for deny, entries, expected in (
                    ("YES", "root\n", "차단 목록 root 항목 1건, 목록 기준 차단"),
                    ("YES", "# root\n", "차단 목록 root 항목 0건, 목록 기준 미차단"),
                    ("NO", "root\n", "허용 목록 root 항목 1건, 목록 기준 허용"),
                    ("NO", "# root\n", "허용 목록 root 항목 0건, 목록 기준 차단"),
                ):
                    with self.subTest(platform=platform, deny=deny, entries=entries):
                        userlist.write_text(entries)
                        (etc / "vsftpd.conf").write_text(
                            f"userlist_enable=YES\nuserlist_deny={deny}\n"
                            f"userlist_file={userlist}\npam_service_name=ciipftp\n"
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], "MANUAL")
                        self.assertIn(expected, run.stdout)
                        self.assertIn("PAM 필수 root 차단 목록 1건", run.stdout)
                        self.assertIn("ProFTPD RootLogin Off 1건, On 0건", run.stdout)
                        self.assertNotIn("private", run.stdout)

    def test_commercial_unix_ftp_access_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name in ("lsfilt", "ipfstat", "pfctl"):
                tool = commands / name
                tool.write_text('#!/bin/sh\nprintf "private-rule\\n"\n')
                tool.chmod(0o755)
            etc = workspace / "etc"
            etc.mkdir()
            explicit = workspace / "private users"
            explicit.write_text("# comment\nprivate-account\n\n")
            explicit.chmod(0o644)
            (etc / "hosts.allow").write_text(
                "ftpd: 192.0.2.53\nsshd: 192.0.2.54\n# ALL: 192.0.2.55\n"
            )
            (etc / "proftpd.conf").write_text(
                "<Limit LOGIN>\n Allow from 192.0.2.53\n DenyAll\n</Limit>\n"
            )
            for platform, filter_label in (
                ("AIX", "IP Security IPv4 활성 목록"),
                ("HP-UX", "IPFilter 인바운드 목록"),
                ("Solaris", "PF 기본 규칙 목록"),
            ):
                source = ROOT / "01.Unix서버" / platform / "U56_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                for deny, mode in (("YES", "차단 목록"), ("NO", "허용 목록")):
                    with self.subTest(platform=platform, mode=mode):
                        (etc / "vsftpd.conf").write_text(
                            f"userlist_enable=YES\nuserlist_deny={deny}\nuserlist_file={explicit}\n"
                        )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], "MANUAL")
                        self.assertIn(f"vsftpd {mode}", run.stdout)
                        self.assertIn("항목 1건, 소유권·0640 기준 미충족", run.stdout)
                        self.assertIn("hosts.allow FTP 관련 규칙 후보 1건", run.stdout)
                        self.assertIn("ProFTPD LOGIN 호스트 허용 1건, 호스트 거부 1건", run.stdout)
                        self.assertIn(f"{filter_label}: 출력 1줄", run.stdout)
                        self.assertNotIn("private-", run.stdout)
                        self.assertNotIn("192.0.2.", run.stdout)

    def test_commercial_unix_ftp_account_shell(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            etc = workspace / "etc"
            etc.mkdir()
            config = etc / "vsftpd.conf"
            passwd = etc / "passwd"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U55_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                cases = (
                    ("backupftp:x:42:42::/private:/bin/sh", "", "MANUAL"),
                    ("ftp:x:42:42::/private:/usr/bin/false", "", "GOOD"),
                    ("service:x:42:42::/private:/bin/sh", "ftp_username=service", "VULNERABLE"),
                    ("service:x:42:42::/private:/usr/sbin/nologin", "ftp_username=service", "GOOD"),
                    ("ftp:x:42:42::/private:/bin/false", "ftp_username=missing", "MANUAL"),
                    ("ftp:x:42:42::/private:/bin/false", "guest_enable=YES\nguest_username=missing", "MANUAL"),
                    ("ftp:x:42:42::/private:/bin/false", "guest_enable=NO\nguest_username=missing", "GOOD"),
                    ("ftp:x:42:42::/private:/bin/false\nftp:x:42:42::/private:/bin/sh", "", "MANUAL"),
                )
                cases += (
                    ("service:x:42:42::/private:/bin/false",
                     "<Anonymous /srv/ftp>\n User service\n</Anonymous>", "GOOD"),
                    ("service:x:42:42::/private:/bin/sh",
                     "<Anonymous /srv/ftp>\n User service\n</Anonymous>", "VULNERABLE"),
                    ("service:x:42:42::/private:/bin/sh",
                     "<IfModule unknown.c>\n<Anonymous /srv/ftp>\nUser service\n</Anonymous>\n</IfModule>", "MANUAL"),
                )
                proftpd = etc / "proftpd.conf"
                for records, settings, expected in cases:
                    with self.subTest(platform=platform, expected=expected, settings=settings):
                        passwd.write_text(records + "\n")
                        proftpd.unlink(missing_ok=True)
                        if settings.startswith("<"):
                            config.unlink(missing_ok=True)
                            proftpd.write_text(settings + "\n")
                        else:
                            config.write_text(settings + "\n")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        self.assertNotIn("/private", run.stdout)

    def test_commercial_unix_ftp_transport_policy(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("ps", 'printf "%s\\n" "$DAEMON"'),
                ("lssrc", '[ "$1:$2" = "-t:ftp" ] || exit 2; printf "ftp inetd inoperative\\n"'),
                ("inetadm", 'printf "ENABLED STATE FMRI\\n%s offline svc:/network/ftp:default\\n" "$SMF"'),
                ("svcs", 'printf "disabled svc:/network/ftp:default\\n"'),
                ("netstat", 'printf "Proto Recv-Q Send-Q Local Address Foreign Address State\\n"; '
                 '[ "$PORT" = 0 ] || printf "tcp 0 0 127.0.0.1:%s 0.0.0.0:* LISTEN\\n" "$PORT"'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            etc = workspace / "etc"
            (etc / "xinetd.d").mkdir(parents=True)
            config = etc / "vsftpd.conf"
            other_configs = {
                etc / "proftpd.conf": "TLSEngine on\nTLSRequired off\nTLSRequired ctrl\n",
                etc / "pure-ftpd" / "conf" / "TLS": "2\n",
                etc / "ftpd.cnf": "TLSv1.2 YES\nCIPHER_LIST private-value\n",
            }
            (etc / "pure-ftpd" / "conf").mkdir(parents=True)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U54_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(etc)))
                for daemon, smf, port, transport, expected in (
                    ("sftp-server", "disabled", 0, None, "GOOD"),
                    ("init", "enabled", 0, None, "MANUAL"),
                    ("vsftpd", "disabled", 21, "NO", "MANUAL"),
                    ("vsftpd", "disabled", 990, "YES", "MANUAL"),
                ):
                    with self.subTest(platform=platform, daemon=daemon, port=port):
                        entry = "ftp stream tcp nowait root /usr/sbin/ftpd ftpd\n"
                        (etc / "inetd.conf").write_text(entry if smf == "enabled" else "#" + entry)
                        if transport is None:
                            config.unlink(missing_ok=True)
                            for file in other_configs:
                                file.unlink(missing_ok=True)
                        else:
                            for file, contents in other_configs.items():
                                file.write_text(contents)
                            config.write_text(
                                f"ssl_enable={transport}\nforce_local_logins_ssl=YES\n"
                                "force_local_data_ssl=YES\nanonymous_enable=YES\n"
                                "force_anon_logins_ssl=YES\nforce_anon_data_ssl=NO\n"
                            )
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "DAEMON": daemon,
                                 "SMF": smf, "PORT": str(port), "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        if transport is not None:
                            self.assertIn(f"vsftpd ssl_enable={transport}", run.stdout)
                            self.assertIn("force_anon_data_ssl=NO", run.stdout)
                            self.assertIn("대상 TCP 로컬 포트 1건", run.stdout)
                            self.assertIn("ProFTPD TLSEngine On 1건, TLSRequired On 0건, Off 1건, 기타 1건", run.stdout)
                            self.assertIn("Pure-FTPd TLS=2", run.stdout)
                            if platform == "AIX":
                                self.assertIn("AIX ftpd 프로토콜·암호군 설정 2건", run.stdout)
                            self.assertNotIn("private-value", run.stdout)

    def test_commercial_unix_ftp_banner_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            dspcat = commands / "dspcat"
            dspcat.write_text('#!/bin/sh\nprintf "(%%s) FTP server (%%s) ready. private-template\\n"\n')
            dspcat.chmod(0o755)
            config = workspace / "etc"
            for directory in ("proftpd", "ftpd", "default"):
                (config / directory).mkdir(parents=True)
            banner = workspace / "private banner.txt"
            banner.write_text("private-message\n")
            (config / "vsftpd.conf").write_text(
                f"ftpd_banner=private-inline\nbanner_file={banner}\n#banner_file=/missing\n"
            )
            (config / "proftpd" / "proftpd.conf").write_text(
                'ServerIdent On\nServerIdent Off\nServerIdent On "private-custom"\n'
            )
            (config / "ftpaccess.ctl").write_text("herald: private-path\n")
            (config / "ftpd" / "ftpaccess").write_text("greeting terse\nsuppressversion yes\n")
            (config / "default" / "ftpd").write_text('BANNER="$(printf private-command)"\n')
            catalog = workspace / "ftpd.cat"
            catalog.touch()
            for platform, specific in (
                ("AIX", "AIX FTP 카탈로그 기본 템플릿 1건"),
                ("HP-UX", "greeting terse 1건"),
                ("Solaris", "Solaris BANNER 선언 1건"),
            ):
                with self.subTest(platform=platform):
                    source = ROOT / "01.Unix서버" / platform / "U53_check.sh"
                    target = workspace / source.relative_to(ROOT)
                    target.parent.mkdir(parents=True)
                    target.write_text(source.read_text().replace("/etc", str(config))
                                      .replace("/usr/lib/nls/msg/en_US/ftpd.cat", str(catalog)))
                    run = subprocess.run(
                        ["/bin/bash", target],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1",
                             "PATH": f"{commands}:{os.environ['PATH']}"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "MANUAL")
                    self.assertIn("vsftpd 직접 배너 1건, 배너 파일 지정 1건, 읽을 수 있는 파일 1건", run.stdout)
                    self.assertIn("ProFTPD ServerIdent 기본 On 1건, Off 1건, 사용자 지정 On 1건", run.stdout)
                    self.assertIn(specific, run.stdout)
                    self.assertNotIn("private", run.stdout)

    def test_commercial_unix_telnet_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("ps", 'printf "%s\\n" "$DAEMON"'),
                ("lssrc", '[ "$1:$2" = "-t:telnet" ] || exit 2; printf "telnet inetd inoperative\\n"'),
                ("inetadm", 'printf "ENABLED STATE FMRI\\n%s offline svc:/network/telnet:default\\n" "$SMF"'),
                ("netstat", '[ "$STATE" != failed ] || exit 1; if [ "$STYLE" = Solaris ]; then '
                 'printf "TCP: IPv4\\n127.0.0.1.%s 127.0.0.2.23 %s\\n" "$PORT" "$STATE"; '
                 'else printf "Proto Recv-Q Send-Q Local Address Foreign Address State\\n'
                 'tcp 0 0 127.0.0.1:%s 127.0.0.2:23 %s\\n" "$PORT" "$STATE"; fi'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U52_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                (config / "xinetd.d").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)))
                for inetd, smf, daemon, port, state, xinetd, expected in (
                    ("# telnet", "disabled", "/usr/bin/telnet", 2323, "LISTEN", False, "GOOD"),
                    ("  telnet stream tcp nowait root /usr/sbin/in.telnetd telnetd", "enabled", "init", 2323, "LISTEN", False, "VULNERABLE"),
                    ("", "disabled", "/usr/sbin/in.telnetd", 2323, "LISTEN", False, "VULNERABLE"),
                    ("", "disabled", "init", 23, "LISTEN", False, "MANUAL"),
                    ("", "disabled", "init", 23, "ESTABLISHED", False, "GOOD"),
                    ("", "disabled", "init", 2323, "LISTEN", True, "VULNERABLE"),
                    ("", "disabled", "init", 2323, "failed", False, "MANUAL"),
                ):
                    with self.subTest(platform=platform, daemon=daemon, port=port, state=state):
                        (config / "inetd.conf").write_text(inetd + "\n")
                        entry = config / "xinetd.d" / "telnet"
                        if xinetd:
                            entry.write_text("service telnet\n{\n disable = no\n}\n")
                        else:
                            entry.unlink(missing_ok=True)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "DAEMON": daemon,
                                 "SMF": smf, "PORT": str(port), "STYLE": platform, "STATE": state,
                                 "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    def test_commercial_unix_tftp_and_talk(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for name, body in (
                ("ps", 'printf "%s\\n" "$DAEMON"'),
                ("lssrc", '[ "$1" = "-t" ] || exit 2; printf "%s inetd inoperative\\n" "$2"'),
                ("inetadm", 'printf "ENABLED STATE FMRI\\n%s online svc:/network/tftp/udp6:default\\n" "$SMF"'),
                ("netstat", 'if [ "$STYLE" = Solaris ]; then '
                 'printf "UDP: IPv4\\nLocal Address Remote Address State\\n127.0.0.1.%s 127.0.0.2.517\\n" "$PORT"; '
                 'else printf "Proto Recv-Q Send-Q Local Address Foreign Address\\nudp 0 0 127.0.0.1:%s 127.0.0.2:517\\n" "$PORT"; fi'),
            ):
                command = commands / name
                command.write_text(f"#!/bin/sh\n{body}\n")
                command.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U44_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "etc"
                (config / "xinetd.d").mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc", str(config)))
                cases = (
                    ("# tftp", "disabled", "init", 8070, False, "GOOD"),
                    ("  tftp dgram udp wait root /usr/sbin/tftpd tftpd", "enabled", "init", 8070, False, "VULNERABLE"),
                    ("", "disabled", "/usr/sbin/in.ntalkd", 8070, False, "VULNERABLE"),
                    ("", "disabled", "init", 69, False, "MANUAL"),
                    ("", "disabled", "init", 8070, True, "VULNERABLE"),
                )
                for inetd, smf, daemon, port, xinetd, expected in cases:
                    with self.subTest(platform=platform, daemon=daemon, port=port, xinetd=xinetd):
                        (config / "inetd.conf").write_text(inetd + "\n")
                        entry = config / "xinetd.d" / "talk"
                        if xinetd:
                            entry.write_text("service talk\n{\n disable = no\n}\n")
                        else:
                            entry.unlink(missing_ok=True)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "DAEMON": daemon,
                                 "SMF": smf, "PORT": str(port), "STYLE": platform, "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    def test_commercial_unix_finger_service(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for command, body in (
                ("ps", '[ "$PROCESS" != failed ] || exit 1; printf "%s\n" "$PROCESS"'),
                ("lssrc", '[ "$1:$2" = "-t:finger" ] || exit 2; printf "finger inetd %s\n" "$SRC"'),
                ("inetadm", '[ "$SMF" != failed ] || exit 1; '
                 'printf "ENABLED STATE FMRI\n%s online svc:/network/finger:default\n" "$SMF"'),
            ):
                executable = commands / command
                executable.write_text(f"#!/bin/sh\n{body}\n")
                executable.chmod(0o755)
            entry = "  finger stream tcp nowait nobody /usr/sbin/fingerd fingerd\n"
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U34_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "inetd.conf"
                target.write_text(source.read_text().replace("/etc/inetd.conf", str(config)))
                cases = (
                    (" # " + entry, "/usr/bin/finger", "inoperative", "disabled", "GOOD"),
                    (entry, "init", "inoperative", "enabled", "VULNERABLE"),
                    ("", "/usr/sbin/in.fingerd", "inoperative", "disabled", "VULNERABLE"),
                    ("", "failed", "inoperative", "failed", "MANUAL"),
                )
                if platform == "AIX":
                    cases += (("", "init", "active", "disabled", "VULNERABLE"),)
                if platform != "Solaris":
                    cases += (("finger # incomplete", "init", "inoperative", "disabled", "MANUAL"),)
                for contents, process, src, smf, expected in cases:
                    with self.subTest(platform=platform, contents=contents, process=process):
                        config.write_text(contents)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "PROCESS": process,
                                 "SRC": src, "SMF": smf, "PATH": f"{commands}:{os.environ['PATH']}"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertIn("Finger", record["item_name"])
                        self.assertEqual(record["final_result"], expected)

    def test_commercial_unix_legacy_service_settings(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            tools = workspace / "bin"
            tools.mkdir()
            inetadm = tools / "inetadm"
            inetadm.write_text(
                '#!/bin/sh\n[ "$SMF_STATE" != failed ] || exit 1\n'
                'printf "ENABLED STATE FMRI\\n%s %s svc:/network/echo:dgram\\n" "$SMF_STATE" "$SMF_STATE"\n',
                encoding="utf-8",
            )
            inetadm.chmod(0o755)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U38_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config = target.parent / "inetd.conf"
                xinetd = target.parent / "xinetd.d"
                xinetd.mkdir()
                target.write_text(source.read_text().replace("/etc/inetd.conf", str(config))
                                  .replace("/etc/xinetd.d", str(xinetd)), encoding="utf-8")
                for scenario, state, expected in (
                    ("disabled", "disabled", "GOOD"),
                    ("enabled", "enabled", "VULNERABLE"),
                    ("unavailable", "failed", "MANUAL"),
                    ("xinetd", "disabled", "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, scenario=scenario):
                        if scenario == "unavailable":
                            config.unlink(missing_ok=True)
                        else:
                            entry = "echo dgram udp wait root internal\n"
                            config.write_text(entry if scenario == "enabled" else "#" + entry, encoding="utf-8")
                        if scenario == "xinetd":
                            (xinetd / "echo").write_text("service echo\n{\n    disable = no\n}\n", encoding="utf-8")
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "PATH": f"{tools}:{os.environ['PATH']}", "SMF_STATE": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Debian runner libraries")
    def test_root_login_check_ignores_unrelated_inetd_services(self):
        for platform in ("Debian", "RedHat"):
            with self.subTest(platform=platform):
                script = ROOT / "01.Unix서버" / platform / "U01_check.sh"
                run = subprocess.run(
                    ["/bin/bash", "-c",
                     'systemctl() { case "${*: -1}" in --version|inetd|xinetd) return 0;; esac; return 1; }; '
                     'service() { case "$1" in inetd|xinetd) return 0;; esac; return 1; }; '
                     'ps() { return 0; }; netstat() { return 1; }; ss() { return 0; }; '
                     'export -f systemctl service ps netstat ss; exec /bin/bash "$1"',
                     "test", script],
                    env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                    capture_output=True, text=True, timeout=10, check=True,
                )
                record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                self.assertEqual(record["final_result"], "GOOD")
                self.assertNotIn("/etc/securetty", record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for Red Hat runner checks")
    def test_redhat_root_login_check_requires_telnet_policy_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            source = ROOT / "01.Unix서버" / "RedHat" / "U01_check.sh"
            script = workspace / source.relative_to(ROOT)
            script.parent.mkdir(parents=True)
            securetty = workspace / "securetty"
            script.write_text(
                source.read_text().replace("/etc/securetty", str(securetty)),
                encoding="utf-8",
            )
            for content, verdict in (
                (None, "MANUAL"),
                ("console\n", "MANUAL"),
                ("console\n  pts/0\n", "VULNERABLE"),
            ):
                with self.subTest(content=content):
                    if content is not None:
                        securetty.write_text(content, encoding="utf-8")
                    run = subprocess.run(
                        ["/bin/bash", "-c",
                         'systemctl() { return 1; }; ps() { return 0; }; '
                         'ss() { printf \'LISTEN 0 64 127.0.0.1:23 0.0.0.0:* users:(("xinetd",pid=20,fd=6))\\n\'; }; '
                         'export -f systemctl ps ss; exec /bin/bash "$1"',
                         "test", script],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        capture_output=True, text=True, timeout=10, check=True,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], verdict)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Debian runner libraries")
    def test_linux_root_login_checks_active_ssh_socket(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            config = workspace / "sshd_config"
            config.write_text("PermitRootLogin prohibit-password\n", encoding="utf-8")
            for platform in ("Debian", "RedHat"):
                with self.subTest(platform=platform):
                    relative = Path("01.Unix서버") / platform / "U01_check.sh"
                    script = workspace / relative
                    script.parent.mkdir(parents=True)
                    script.write_text(
                        (ROOT / relative).read_text().replace("/etc/ssh/sshd_config", str(config)),
                        encoding="utf-8",
                    )
                    run = subprocess.run(
                        ["/bin/bash", "-c",
                         'systemctl() { case "$*" in --version|is-active*ssh.socket*) return 0;; esac; return 1; }; '
                         'sshd() { printf "permitrootlogin prohibit-password\\n"; }; '
                         'service() { return 1; }; ps() { return 0; }; netstat() { return 1; }; ss() { return 0; }; '
                         'export -f systemctl sshd service ps netstat ss; exec /bin/bash "$1"',
                         "test", script],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        capture_output=True, text=True, timeout=10, check=True,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], "VULNERABLE")
                    self.assertIn("prohibit-password", record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Debian runner libraries")
    def test_debian_root_login_check_completes_with_telnet_only(self):
        script = ROOT / "01.Unix서버" / "Debian" / "U01_check.sh"
        run = subprocess.run(
            ["/bin/bash", "-c",
             'systemctl() { return 1; }; service() { return 1; }; '
             'ps() { return 0; }; netstat() { return 1; }; '
             'ss() { printf "LISTEN 0 128 127.0.0.1:23 0.0.0.0:*\\n"; }; '
             'export -f systemctl service ps netstat ss; exec /bin/bash "$1"',
             "test", script],
            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
        self.assertIn("[Telnet Process/Port]", record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Debian runner libraries")
    def test_linux_inetd_service_with_bind_address(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            helper = workspace / "lib" / "linux_inet_services.sh"
            helper.write_text(
                helper.read_text().replace("/etc/", f"{workspace}/etc/").replace(
                    "/proc/", f"{workspace}/proc/"),
                encoding="utf-8",
            )
            config = workspace / "etc" / "inetd.conf"
            config.parent.mkdir()
            for service, expected in (
                ("shell", "VULNERABLE"),
                ("127.0.0.1:shell", "VULNERABLE"),
                ("[::1]:shell", "VULNERABLE"),
                ("#127.0.0.1:shell", "GOOD"),
                ("shell:echo", "GOOD"),
                ("127.0.0.1:", "GOOD"),
                ("514", "MANUAL"),
                ("[::1]:514", "MANUAL"),
                ("#127.0.0.1:514", "GOOD"),
                ("1514", "GOOD"),
            ):
                config.write_text(
                    f"{service} stream tcp4 nowait root /usr/sbin/example example\n",
                    encoding="utf-8",
                )
                for platform in ("Debian", "RedHat"):
                    with self.subTest(service=service, platform=platform):
                        source = ROOT / "01.Unix서버" / platform / "U36_check.sh"
                        target = workspace / source.relative_to(ROOT)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(source, target)
                        run = subprocess.run(
                            ["/bin/bash", "-c",
                             'ss() { return 0; }; systemctl() { return 1; }; '
                             'export -f ss systemctl; exec /bin/bash "$1"', "test", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Debian runner libraries")
    def test_linux_xinetd_uninspected_configuration_requires_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            helper = workspace / "lib" / "linux_inet_services.sh"
            helper.write_text(
                helper.read_text().replace("/etc/", f"{workspace}/etc/").replace(
                    "/proc/", f"{workspace}/proc/"),
                encoding="utf-8",
            )
            config = workspace / "etc" / "xinetd.conf"
            config.parent.mkdir()
            for platform in ("Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / "U52_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                shutil.copyfile(source, target)
                for content, service_config, expected in (
                    (f"includedir {workspace}/etc/xinetd.d/\n", "", "GOOD"),
                    ("# includedir /site/legacy-services\n", "", "GOOD"),
                    ("includedir /site/legacy-services\n", "", "MANUAL"),
                    ("include /site/legacy-services/telnet\n", "", "MANUAL"),
                    ("service telnet\n{\n    disable = no\n}\n", "", "MANUAL"),
                    ("service daytime\n{\n    disable = no\n}\n", "", "GOOD"),
                    ("", "disable = yes\ndisable = yes\n", "GOOD"),
                    ("", "disable = no\ndisable = no\n", "VULNERABLE"),
                    ("", "disable = yes\ndisable = no\n", "MANUAL"),
                    ("", "disable = yes\ndisable = unknown\n", "MANUAL"),
                ):
                    with self.subTest(platform=platform, content=content, service_config=service_config):
                        config.write_text(content, encoding="utf-8")
                        service_file = config.parent / "xinetd.d" / "telnet"
                        service_file.parent.mkdir(exist_ok=True)
                        if service_config:
                            service_file.write_text(service_config, encoding="utf-8")
                        else:
                            service_file.unlink(missing_ok=True)
                        run = subprocess.run(
                            ["/bin/bash", "-c",
                             'ss() { return 0; }; systemctl() { return 1; }; '
                             'export -f ss systemctl; exec /bin/bash "$1"', "test", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for orphan ownership fixtures")
    def test_commercial_unix_orphan_ownership_uses_filesystem_scan(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tree = root / "scan"
            tree.mkdir()
            (root / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U15_check.sh"
                script = root / source.relative_to(ROOT)
                script.parent.mkdir(parents=True)
                script.write_text(source.read_text(), encoding="utf-8")
                orphan = tree / "file with\nnewline"
                orphan.touch()
                for uid, gid, failure, verdict in (
                    (0, 0, "0", "GOOD"),
                    (424242, 0, "0", "VULNERABLE"),
                    (0, 424242, "0", "VULNERABLE"),
                    (424242, 424242, "0", "VULNERABLE"),
                    (0, 0, "1", "MANUAL"),
                    (424242, 424242, "marker", "MANUAL" if platform == "Solaris" else "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, uid=uid, gid=gid, failure=failure):
                        os.chown(orphan, uid, gid)
                        run = subprocess.run(
                            ["/bin/bash", "-c", '''
                            find() {
                                if [ "$CIIP_TEST_FIND_FAILURE" = 1 ]; then return 1; fi
                                [ "$1" = / ] || return 2
                                case "$2:$3:$4:$5" in
                                    '!:-local:-prune:-o'|'-fstype:nfs:-prune:-o') ;;
                                    *) return 2 ;;
                                esac
                                shift 5
                                if [ "$CIIP_TEST_FIND_FAILURE" = marker ]; then
                                    args=("$@")
                                    for index in "${!args[@]}"; do
                                        if [ "${args[index]}" = /usr/bin/printf ]; then args[index]=/bin/false; fi
                                    done
                                    set -- "${args[@]}"
                                fi
                                command find "$CIIP_TEST_TREE" "$@"
                            }
                            export -f find
                            exec /bin/bash "$1"
                            ''', "test", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_TEST_TREE": str(tree), "CIIP_TEST_FIND_FAILURE": failure},
                            capture_output=True, text=True, timeout=10, check=True,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], verdict)
                        if verdict == "VULNERABLE":
                            self.assertIn("1건", record["command_result"])
                            self.assertNotIn(orphan.name, record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for Unix runner fixtures")
    def test_commercial_unix_device_inventory_does_not_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            dev = workspace / "dev"
            nested = dev / "subdir"
            nested.mkdir(parents=True)
            for number in range(105):
                (dev / f"device-{number:03d}").symlink_to("/dev/null")
            regular = nested / "name with\nnewline"
            broken = nested / "dangling"
            linked_file = nested / "regular-file-link"
            outside_file = workspace / "outside-inventory"
            outside_file.touch()
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U26_check.sh"
                script = workspace / source.relative_to(ROOT)
                script.parent.mkdir(parents=True)
                script.write_text(source.read_text().replace("/dev", str(dev)), encoding="utf-8")
                for mode, verdict, count in (
                    ("normal", "GOOD", "장치 노드 105개"),
                    ("regular", "MANUAL", "일반 파일 1개"),
                    ("file-link", "MANUAL", "일반 파일 링크 1개"),
                    ("broken", "MANUAL", "끊어진 링크 1개"),
                    ("failed", "MANUAL", "검색 완료 false"),
                ):
                    with self.subTest(platform=platform, mode=mode):
                        regular.unlink(missing_ok=True)
                        broken.unlink(missing_ok=True)
                        linked_file.unlink(missing_ok=True)
                        if mode == "regular":
                            regular.touch()
                        if mode == "broken":
                            broken.symlink_to("missing")
                        if mode == "file-link":
                            linked_file.symlink_to(outside_file)
                        run = subprocess.run(
                            ["/bin/bash", "-c", '''
                            find() {
                                if [ "$CIIP_TEST_FIND_FAILURE" = 1 ]; then return 1; fi
                                command find "$@"
                            }
                            export -f find
                            exec /bin/bash "$1"
                            ''', "test", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_TEST_FIND_FAILURE": str(int(mode == "failed"))},
                            capture_output=True, text=True, timeout=15, check=True,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], verdict)
                        self.assertIn(count, record["command_result"])
                        self.assertNotIn(outside_file.name, record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "GNU find is needed for the Linux device fixture")
    def test_linux_device_inventory_reports_regular_file_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            devices = workspace / "dev"
            devices.mkdir()
            try:
                os.mknod(devices / "null", stat.S_IFCHR | 0o600, os.makedev(1, 3))
            except PermissionError:
                self.skipTest("Creating the isolated fixture requires permission to make device nodes")
            target = workspace / "outside-inventory"
            target.touch()
            (devices / "stdin").symlink_to("/proc/self/fd/0")
            link = devices / "regular-link"
            for platform in ("Debian", "RedHat"):
                source = ROOT / "01.Unix서버" / platform / "U26_check.sh"
                script = workspace / source.relative_to(ROOT)
                script.parent.mkdir(parents=True)
                script.write_text(source.read_text().replace("/dev", str(devices)), encoding="utf-8")
                for expected in ("GOOD", "MANUAL"):
                    with self.subTest(platform=platform, verdict=expected):
                        link.unlink(missing_ok=True)
                        if expected == "MANUAL":
                            link.symlink_to(target)
                        with target.open() as stdin:
                            run = subprocess.run(
                                ["/bin/bash", script], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                                stdin=stdin, capture_output=True, text=True, timeout=15, check=True,
                            )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        count = int(expected == "MANUAL")
                        self.assertIn(f"일반 파일 링크 {count}개", record["command_result"])
                        self.assertNotIn(target.name, record["command_result"])

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for startup ownership fixtures")
    def test_commercial_unix_startup_checks_link_targets_beyond_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            for platform, startup in (
                ("AIX", "etc/rc.d/rc2.d"),
                ("HP-UX", "sbin/rc2.d"),
                ("Solaris", "etc/rc2.d"),
            ):
                tree = workspace / platform
                directory = tree / startup
                directory.mkdir(parents=True)
                for number in range(60):
                    (directory / f"S{number:02d}fixture").touch()
                source = ROOT / "01.Unix서버" / platform / "U17_check.sh"
                script = workspace / source.relative_to(ROOT)
                script.parent.mkdir(parents=True, exist_ok=True)
                script.write_text(
                    source.read_text().replace("/etc/", f"{tree}/etc/").replace(
                        "/sbin/", f"{tree}/sbin/"),
                    encoding="utf-8",
                )
                link = directory / "S99linked"
                destination = tree / "linked-target"
                link.symlink_to(destination)
                for mode, expected in ((0o644, "GOOD"), (0o666, "VULNERABLE"), (None, "MANUAL")):
                    with self.subTest(platform=platform, mode=mode):
                        if mode is not None:
                            destination.touch()
                            destination.chmod(mode)
                        else:
                            destination.unlink()
                        run = subprocess.run(
                            ["/bin/bash", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, timeout=15, check=True,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for startup ownership fixtures")
    def test_commercial_unix_failed_file_inspection_is_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrapper = root / "inspect"
            wrapper.write_text('#!/bin/bash\n[[ "${!#}" != */unread ]] || exit 1\nexec /bin/bash "$@"\n')
            wrapper.chmod(0o755)
            tree = root / "tree"
            tree.mkdir()
            (tree / "normal").symlink_to("/dev/null")
            (tree / "unread").touch()
            startup = root / "startup"
            startup.mkdir()
            (startup / "normal").touch()
            (startup / "unread").touch()
            command = '''
                set -o pipefail
                find() {
                    local index args=("$@")
                    for index in "${!args[@]}"; do
                        if [[ "${args[index]}" == "$BASH" ]]; then args[index]="$CIIP_TEST_INSPECT"; fi
                    done
                    command find "${args[@]}"
                }
                source "$1"
                "$2" "$3" "$4"
                printf "%s\\n%s\\n" "$diagnosis_result" "$command_result"
            '''
            for library, function, first, second, count in (
                ("unix_device_inventory.sh", "audit_unix_device_inventory", tree, ";", "확인 필요 1개"),
                ("unix_startup_permissions.sh", "audit_unix_startup_permissions", ";", startup, "확인 필요 1개"),
            ):
                with self.subTest(library=library):
                    run = subprocess.check_output(
                        ["/bin/bash", "-c", command, "test", ROOT / "lib" / library, function, first, second],
                        env={**os.environ, "CIIP_TEST_INSPECT": str(wrapper)}, text=True, timeout=10,
                    )
                    self.assertEqual(run.splitlines()[0], "MANUAL")
                    self.assertIn(count, run)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for startup ownership fixtures")
    def test_aix_startup_permissions_check_extended_security_marker(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            commands = root / "bin"
            commands.mkdir()
            (commands / "uname").write_text("#!/bin/sh\necho AIX\n")
            (commands / "ls").write_text(
                '#!/bin/sh\nif [ "$1" = -eldnL ]; then\n'
                '  /bin/ls -ldnL "$2" | sed "s/^\\(..........\\)/\\1$TEST_MARKER/"\n'
                'else\n  exec /bin/ls "$@"\nfi\n'
            )
            for program in commands.iterdir():
                program.chmod(0o755)
            script = root / "startup"
            script.touch()
            script.chmod(0o644)
            for marker, expected in (("-", "GOOD"), ("+", "MANUAL")):
                with self.subTest(marker=marker):
                    run = subprocess.check_output(
                        ["/bin/bash", "-c", 'source "$1"; audit_unix_startup_permissions ";" "$2"; '
                         'printf "%s" "$diagnosis_result"', "test",
                         ROOT / "lib/unix_startup_permissions.sh", script],
                        env={**os.environ, "TEST_MARKER": marker, "PATH": f"{commands}:{os.environ['PATH']}"},
                        text=True, timeout=10,
                    )
                    self.assertEqual(run, expected)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for permission fixtures")
    def test_commercial_unix_special_permissions_are_not_sampled(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            files = [tree / f"item-{number:03d}" for number in range(105)]
            for path in files:
                path.touch()
            (tree / "sticky-directory").mkdir(mode=0o1777)
            (tree / "sticky-directory").chmod(0o1777)
            for platform in ("AIX", "HP-UX", "Solaris"):
                script = ROOT / "01.Unix서버" / platform / "U23_check.sh"
                for mode, verdict in (
                    ("clear", "GOOD"), ("special", "MANUAL"),
                    ("failure", "MANUAL"), ("callback_failure", "MANUAL"),
                ):
                    with self.subTest(platform=platform, mode=mode):
                        for path in files:
                            path.chmod(0o4755 if mode in ("special", "callback_failure") else 0o755)
                        if mode == "special":
                            files[-1].chmod(0o3755)
                        run = subprocess.run(
                            ["/bin/bash", "-c", '''
                            find() {
                                if [ "$CIIP_TEST_MODE" = failure ]; then return 1; fi
                                [ "$1" = / ] || return 2
                                case "$2:$3:$4:$5" in
                                    '!:-local:-prune:-o'|'-fstype:nfs:-prune:-o') ;;
                                    *) return 2 ;;
                                esac
                                shift 5
                                if [ "$CIIP_TEST_MODE" = callback_failure ]; then
                                    arguments=("$@")
                                    for index in "${!arguments[@]}"; do
                                        if [ "${arguments[index]}" = "$BASH" ]; then
                                            arguments[index]=/bin/false
                                        fi
                                    done
                                    set -- "${arguments[@]}"
                                fi
                                command find "$CIIP_TEST_TREE" "$@"
                            }
                            export -f find
                            exec /bin/bash "$1"
                            ''', "test", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_TEST_MODE": mode, "CIIP_TEST_TREE": str(tree)},
                            capture_output=True, text=True, timeout=15, check=True,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], verdict)
                        evidence = record["command_result"]
                        if mode == "special":
                            for count in ("SUID 104건", "SGID 1건", "sticky 1건"):
                                self.assertIn(count, evidence)
                        elif mode == "failure":
                            self.assertIn("검색 완료 false", evidence)
                        elif mode == "callback_failure" and platform != "Solaris":
                            self.assertIn("확인 필요 105건", evidence)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux is needed for permission fixtures")
    def test_commercial_unix_world_writable_inventory_does_not_sample(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            files = [tree / f"file-{number:02d}" for number in range(35)]
            for path in files:
                path.touch()
            shared = tree / "shared"
            shared.mkdir()
            for platform in ("AIX", "HP-UX", "Solaris"):
                script = ROOT / "01.Unix서버" / platform / "U25_check.sh"
                for mode, verdict, evidence in (
                    ("sticky", "GOOD", "sticky 디렉터리 1개"),
                    ("files", "MANUAL", "쓰기 가능 파일 35개"),
                    ("directory", "MANUAL", "쓰기 가능 디렉터리 1개"),
                    ("failure", "MANUAL", "검색 완료 false"),
                    ("callback_failure", "MANUAL",
                     "검색 완료 false" if platform == "Solaris" else "확인 필요 36개"),
                ):
                    with self.subTest(platform=platform, mode=mode):
                        for path in files:
                            path.chmod(0o666 if mode in ("files", "callback_failure") else 0o644)
                        shared.chmod(0o777 if mode == "directory" else 0o1777)
                        run = subprocess.run(
                            ["/bin/bash", "-c", '''
                            find() {
                                if [ "$CIIP_TEST_MODE" = failure ]; then return 1; fi
                                [ "$1" = / ] || return 2
                                case "$2:$3:$4:$5" in
                                    '!:-local:-prune:-o'|'-fstype:nfs:-prune:-o') ;;
                                    *) return 2 ;;
                                esac
                                shift 5
                                if [ "$CIIP_TEST_MODE" = callback_failure ]; then
                                    arguments=("$@")
                                    for index in "${!arguments[@]}"; do
                                        if [ "${arguments[index]}" = "$BASH" ]; then
                                            arguments[index]=/bin/false
                                        fi
                                    done
                                    set -- "${arguments[@]}"
                                fi
                                command find "$CIIP_TEST_TREE" "$@"
                            }
                            export -f find
                            exec /bin/bash "$1"
                            ''', "test", script],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_TEST_MODE": mode, "CIIP_TEST_TREE": str(tree)},
                            capture_output=True, text=True, timeout=15, check=True,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], verdict)
                        self.assertIn(evidence, record["command_result"])

    def test_commercial_unix_r_command_service_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            commands = workspace / "bin"
            commands.mkdir()
            for program, body in (
                ("lssrc", '#!/bin/sh\n[ "$1" = "-t" ] || exit 2\n'
                 '[ "$SRC_STATE" != failed ] || exit 1\nprintf "%s inetd %s\\n" "$2" "$SRC_STATE"\n'),
                ("inetadm", '#!/bin/sh\n[ "$SMF_STATE" != failed ] || exit 1\n'
                 'printf "ENABLED STATE FMRI\\n%s %s svc:/network/shell:default\\n" "$SMF_STATE" "$SMF_STATE"\n'),
            ):
                executable = commands / program
                executable.write_text(body, encoding="utf-8")
                executable.chmod(0o755)
            for platform, config, src, smf, expected in (
                ("AIX", "#shell\n", "inoperative", "", "GOOD"),
                ("AIX", "#shell\n", "active", "", "VULNERABLE"),
                ("AIX", "#shell\n", "failed", "", "MANUAL"),
                ("HP-UX", "#login stream tcp nowait root /usr/lbin/rlogind rlogind\n", "", "", "GOOD"),
                ("HP-UX", "login stream tcp nowait root /usr/lbin/rlogind rlogind\n", "", "", "VULNERABLE"),
                ("HP-UX", None, "", "", "MANUAL"),
                ("Solaris", None, "", "disabled", "GOOD"),
                ("Solaris", None, "", "enabled", "VULNERABLE"),
                ("Solaris", None, "", "failed", "MANUAL"),
            ):
                with self.subTest(platform=platform, expected=expected):
                    source = ROOT / "01.Unix서버" / platform / "U36_check.sh"
                    target = workspace / source.relative_to(ROOT)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    path = target.parent / "inetd.conf"
                    if config is None:
                        path.unlink(missing_ok=True)
                    else:
                        path.write_text(config, encoding="utf-8")
                    target.write_text(source.read_text().replace("/etc/inetd.conf", str(path)), encoding="utf-8")
                    run = subprocess.run(
                        ["/bin/bash", target],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1", "PATH": f"{commands}:{os.environ['PATH']}",
                             "SRC_STATE": src, "SMF_STATE": smf},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                    self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_commercial_unix_r_command_trust_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U27_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                home = target.parent / "home"
                home.mkdir()
                passwd = target.parent / "passwd"
                passwd.write_text(f"fixture:x:2001:2001:fixture:{home}:/bin/sh\n", encoding="utf-8")
                target.write_text(source.read_text().replace("/etc/", f"{target.parent}/"), encoding="utf-8")
                trust = home / ".rhosts"
                for state, mode, content, expected in (
                    ("ACTIVE", 0o600, "host.example fixture\n", "GOOD"),
                    ("ACTIVE", 0o640, "host.example fixture\n", "VULNERABLE"),
                    ("INACTIVE", 0o640, "host.example fixture\n", "GOOD"),
                    ("UNKNOWN", 0o640, "host.example fixture\n", "MANUAL"),
                    ("ACTIVE", 0o600, "+\n", "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, state=state, mode=mode, expected=expected):
                        trust.write_text(content, encoding="utf-8")
                        os.chown(trust, 2001, 0)
                        trust.chmod(mode)
                        run = subprocess.run(
                            ["/bin/bash", target],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1", "CIIP_R_COMMAND_SERVICE_STATE": state},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(sys.platform.startswith("linux") and os.geteuid() == 0,
                         "Linux root is needed for service-owner fixtures")
    def test_commercial_unix_service_configuration_permissions(self):
        bin_uid = int(subprocess.check_output(["id", "-u", "bin"], text=True))
        sys_uid = int(subprocess.check_output(["id", "-u", "sys"], text=True))
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                directory = workspace / "01.Unix서버" / platform
                directory.mkdir(parents=True)
                fixture = directory / "etc"
                fixture.mkdir()
                for item in (20, 21, 22):
                    script = f"U{item}_check.sh"
                    source = ROOT / "01.Unix서버" / platform / script
                    (directory / script).write_text(
                        source.read_text().replace("/etc/", f"{fixture}/"), encoding="utf-8",
                    )
                for item, settings, expected in (
                    (20, (), "MANUAL"),
                    (20, (("inetd.conf", 0o400, 0), ("xinetd.conf", 0o600, 0)), "GOOD"),
                    (20, (("inetd.conf", 0o600, 0), ("xinetd.conf", 0o640, 0)), "VULNERABLE"),
                    (20, (("inetd.conf", 0o640, 0), ("xinetd.conf", 0o600, 0)), "VULNERABLE"),
                    (21, (), "MANUAL"),
                    (21, (("syslog.conf", 0o640, bin_uid), ("rsyslog.conf", 0o600, sys_uid)), "GOOD"),
                    (21, (("syslog.conf", 0o631, 0), ("rsyslog.conf", 0o640, 0)), "VULNERABLE"),
                    (21, (("syslog.conf", 0o640, 0), ("rsyslog.conf", 0o631, 0)), "VULNERABLE"),
                    (21, (("syslog.conf", 0o640, 1000),), "VULNERABLE"),
                    (22, (), "MANUAL"),
                    (22, (("services", 0o640, bin_uid),), "GOOD"),
                    (22, (("services", 0o644, sys_uid),), "GOOD"),
                    (22, (("services", 0o641, 0),), "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, item=item, settings=settings):
                        for name, mode, uid in settings:
                            file = fixture / name
                            file.touch()
                            os.chown(file, uid, 0)
                            file.chmod(mode)
                        run = subprocess.run(
                            ["/bin/bash", directory / f"U{item}_check.sh"],
                            env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        for name, _, _ in settings:
                            (fixture / name).unlink()

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_commercial_unix_passwd_and_hosts_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                for item, filename in ((16, "passwd"), (19, "hosts")):
                    source = ROOT / "01.Unix서버" / platform / f"U{item}_check.sh"
                    target = workspace / source.relative_to(ROOT)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    fixture_dir = target.parent / f"fixture-{item}"
                    fixture_dir.mkdir()
                    fixture = fixture_dir / filename
                    target.write_text(source.read_text().replace("/etc/", f"{fixture_dir}/"), encoding="utf-8")
                    for mode, uid, gid, expected in (
                        (None, 0, 0, "MANUAL"),
                        (0o644, 0, 100, "GOOD"),
                        (0o640, 0, 0, "GOOD"),
                        (0o641, 0, 0, "VULNERABLE"),
                        (0o664, 0, 0, "VULNERABLE"),
                        (0o644, 100, 0, "VULNERABLE"),
                    ):
                        with self.subTest(platform=platform, item=item, mode=mode, uid=uid, gid=gid):
                            if mode is not None:
                                fixture.touch()
                                os.chown(fixture, uid, gid)
                                fixture.chmod(mode)
                            run = subprocess.run(
                                ["/bin/bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                                capture_output=True, text=True, check=True, timeout=10,
                            )
                            record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                            self.assertEqual(record["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("setfacl"), "root and setfacl required")
    def test_unix_root_file_checks_distinguish_extended_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            (workspace / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            for platform in ("AIX", "HP-UX", "Solaris", "Debian", "RedHat"):
                controls = ((63, "sudoers"),)
                if platform in ("AIX", "HP-UX", "Solaris"):
                    controls += ((16, "passwd"), (19, "hosts"), (20, "inetd.conf"),
                                 (21, "syslog.conf"), (22, "services"), (29, "hosts.lpd"))
                for item, name in controls:
                    source = ROOT / "01.Unix서버" / platform / f"U{item}_check.sh"
                    target = workspace / source.relative_to(ROOT)
                    config = target.parent / f"etc-{item}"
                    config.mkdir(parents=True)
                    target.write_text(source.read_text().replace("/etc/", f"{config}/"))
                    file = config / name
                    file.touch()
                    file.chmod(0o600)
                    subprocess.run(["setfacl", "-m", "u:65534:r--,m::---", file],
                                   check=True, capture_output=True)
                    for mode, expected in ((0o600, "MANUAL"), (0o666, "VULNERABLE")):
                        with self.subTest(platform=platform, item=item, mode=mode):
                            file.chmod(mode)
                            result = subprocess.run(
                                ["/bin/bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                                capture_output=True, check=True, text=True, timeout=10,
                            ).stdout
                            report, _ = json.JSONDecoder().raw_decode(result[result.index("{"):])
                            self.assertEqual(report["final_result"], expected)

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_commercial_unix_environment_file_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U24_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                config, user_home, root_home = (target.parent / name for name in ("etc", "user", "root"))
                for directory in (config, user_home, root_home):
                    directory.mkdir()
                (config / "passwd").write_text(
                    f"root:x:0:0:root:{root_home}:/bin/sh\n"
                    f"fixture:x:2001:2001:fixture:{user_home}:/bin/sh\n", encoding="utf-8",
                )
                target.write_text(source.read_text().replace("/etc/", f"{config}/"), encoding="utf-8")
                profile = user_home / ".profile"
                root_profile = root_home / ".profile"
                scenarios = [
                    ("missing", None, 0, 0, "MANUAL"),
                    ("root owner", profile, 0, 0o644, "GOOD"),
                    ("account owner", profile, 2001, 0o644, "GOOD"),
                    ("group write", profile, 2001, 0o664, "VULNERABLE"),
                    ("other owner", profile, 2002, 0o644, "VULNERABLE"),
                    ("root home", root_profile, 0, 0o646, "VULNERABLE"),
                ]
                if shutil.which("setfacl"):
                    scenarios.extend((
                        ("ACL read", profile, 2001, 0o640, "MANUAL"),
                        ("ACL write", profile, 2001, 0o660, "VULNERABLE"),
                    ))
                for scenario, file, uid, mode, expected in scenarios:
                    with self.subTest(platform=platform, scenario=scenario):
                        if file is not None:
                            file.touch()
                            os.chown(file, uid, 0)
                            file.chmod(mode)
                            if scenario.startswith("ACL "):
                                permissions = "r--" if scenario == "ACL read" else "rw-"
                                subprocess.run(["setfacl", "-m", f"u:65534:{permissions}", file],
                                               check=True, capture_output=True)
                        run = subprocess.run(
                            ["/bin/bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(record["final_result"], expected)
                        if expected == "VULNERABLE":
                            self.assertIn(str(file), record["command_result"])
                        if file is not None:
                            file.unlink()

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("perl"), "root and Perl required")
    def test_commercial_unix_cron_and_at_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U37_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                bin_dir, config, spool = (target.parent / folder for folder in ("bin", "cron.d", "spool"))
                for directory in (bin_dir, config, spool / "crontabs", spool / "atjobs" / "nested"):
                    directory.mkdir(parents=True)
                fixture = (source.read_text().replace("/usr/bin ", f"{bin_dir} ")
                           .replace("/var/adm/cron", str(config) if platform != "Solaris" else "/var/adm/cron")
                           .replace("/etc/cron.d ", f"{config if platform == 'Solaris' else target.parent / 'legacy-cron.d'} ")
                           .replace("/var/spool/cron/", f"{spool}/")
                           .replace("/etc/crontab", f"{target.parent}/crontab")
                           .replace("/etc/cron.", f"{target.parent}/cron.")
                           .replace("/etc/at.", f"{target.parent}/at."))
                target.write_text(fixture, encoding="utf-8")
                files = (bin_dir / "crontab", bin_dir / "at", config / "cron.allow",
                         spool / "atjobs" / "nested" / ".job")
                scenarios = [
                    ("missing", (), "MANUAL"),
                    ("restricted", (0o750, 0o750, 0o640, 0o600), "GOOD"),
                    ("other execute", (0o751, 0o750, 0o640, 0o600), "VULNERABLE"),
                    ("setuid", (0o4750, 0o750, 0o640, 0o600), "VULNERABLE"),
                    ("at job write", (0o750, 0o750, 0o640, 0o660), "VULNERABLE"),
                    ("at job owner", (0o750, 0o750, 0o640, 0o600), "VULNERABLE"),
                ]
                if shutil.which("setfacl"):
                    scenarios.extend((
                        ("ACL on crontab", (0o750, 0o750, 0o640, 0o600), "MANUAL"),
                        ("ACL on at job", (0o750, 0o750, 0o640, 0o600), "MANUAL"),
                        ("ACL and mode violation", (0o750, 0o750, 0o640, 0o660), "VULNERABLE"),
                    ))
                for scenario, modes, expected in scenarios:
                    for path in files:
                        path.unlink(missing_ok=True)
                    for path, mode in zip(files, modes):
                        path.touch()
                        path.chmod(mode)
                    if scenario == "at job owner":
                        os.chown(files[-1], 65534, 0)
                    if scenario.startswith("ACL "):
                        file = files[0] if scenario == "ACL on crontab" else files[-1]
                        subprocess.run(["setfacl", "-m", "u:65534:r--", file], check=True, capture_output=True)
                        file.chmod(modes[files.index(file)])
                    for interpreter in (
                        ["/bin/bash", target],
                        ["/bin/bash", "-c",
                         'command() { [[ "$*" == "-v perl" ]] && return 1; builtin command "$@"; }; '
                         'export -f command; exec /bin/bash "$1"', "bash", target],
                    ):
                        with self.subTest(platform=platform, scenario=scenario, fallback=len(interpreter) > 2):
                            run = subprocess.run(
                                interpreter, env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                                capture_output=True, text=True, check=True, timeout=10,
                            )
                            record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                            self.assertEqual(record["final_result"], expected)

    def test_commercial_unix_checks_load_without_running_diagnostics(self):
        for platform in ("AIX", "HP-UX", "Solaris"):
            folder = ROOT / "01.Unix서버" / platform
            for number in range(1, 68):
                script = folder / f"U{number:02}_check.sh"
                with self.subTest(platform=platform, number=number):
                    run = subprocess.run(
                        ["/bin/bash", "-c", 'source "$1" && declare -F diagnose >/dev/null', "bash", script],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertEqual(run.stderr, "")

    @unittest.skipUnless(os.geteuid() == 0, "root is needed for ownership fixtures")
    def test_commercial_unix_root_home_permissions(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            passwd = workspace / "passwd"
            home = workspace / "root home"
            link = workspace / "root"
            link.symlink_to(home, target_is_directory=True)
            passwd.write_text(f"root:x:0:0:root:{link}:/bin/sh\n")
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U31_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/passwd", str(passwd)))
                for mode, owner, expected in (
                    (None, 0, "MANUAL"),
                    (0o750, 0, "GOOD"),
                    (0o1777, 0, "VULNERABLE"),
                    (0o2770, 0, "MANUAL"),
                    (0o750, 65534, "VULNERABLE"),
                ):
                    with self.subTest(platform=platform, mode=mode, owner=owner):
                        if home.exists():
                            home.rmdir()
                        if mode is not None:
                            home.mkdir()
                            home.chmod(mode)
                            os.chown(home, owner, 0)
                        run = subprocess.run(
                            ["/bin/bash", "-c", 'UNIX_RUNALL_MODE=1 /bin/bash "$1"', "bash", target],
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    @unittest.skipUnless(shutil.which("perl"), "Perl is needed to distinguish lookup errors")
    def test_commercial_unix_login_home_existence(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            passwd = workspace / "passwd"
            home = workspace / "home"
            home.mkdir()
            regular = workspace / "file"
            regular.touch()
            missing = workspace / "missing"
            loop = workspace / "loop"
            loop.symlink_to(loop)
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U32_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/passwd", str(passwd)))
                cases = (
                    (f"root:x:0:0::{home}:/bin/sh", "GOOD"),
                    (f"root:x:0:0::{regular}:/bin/sh", "VULNERABLE"),
                    (f"root:x:0:0::{missing}:/bin/sh", "VULNERABLE"),
                    (f"root:x:0:0::{loop}:/bin/sh", "MANUAL"),
                    (f"root:x:0:0::{home}:/bin/sh\nsvc:x:1001:0::{missing}:/usr/sbin/nologin", "GOOD"),
                    (f"root:x:bad:0::{home}:/bin/sh", "MANUAL"),
                    ("", "MANUAL"),
                )
                for records, expected in cases:
                    with self.subTest(platform=platform, records=records):
                        passwd.write_text(records)
                        run = subprocess.run(
                            ["/bin/bash", "-c", 'UNIX_RUNALL_MODE=1 /bin/bash "$1"', "bash", target],
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    def test_commercial_unix_hidden_home_entries(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            passwd = workspace / "passwd"
            for platform in ("AIX", "HP-UX", "Solaris"):
                home = workspace / f"{platform} root home"
                home.mkdir()
                source = ROOT / "01.Unix서버" / platform / "U33_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                target.write_text(source.read_text().replace("/etc/passwd", str(passwd)))
                for scenario, expected in (
                    ("empty", "GOOD"), ("hidden", "MANUAL"), ("missing", "MANUAL"),
                ):
                    with self.subTest(platform=platform, scenario=scenario):
                        selected = workspace / "missing" if scenario == "missing" else home
                        passwd.write_text(f"root:x:0:0::{selected}:/bin/sh\n")
                        if scenario == "hidden":
                            (home / "visible" / ".private").mkdir(parents=True)
                            (home / "visible" / ".private" / ".name\nwith newline").touch()
                            (home / ".dangling").symlink_to("absent")
                        run = subprocess.run(
                            ["/bin/bash", "-c", 'UNIX_RUNALL_MODE=1 /bin/bash "$1"', "bash", target],
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)
                        if scenario == "hidden":
                            self.assertIn("숨김 파일 1개, 디렉터리 1개, 링크 1개", run.stdout)
                            self.assertNotIn(".private", run.stdout)
                            shutil.rmtree(home / "visible")
                            (home / ".dangling").unlink()

    def test_commercial_unix_umask_verdicts(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            first = workspace / "profile"
            second = workspace / "login"
            defaults = workspace / "default" / "login"
            defaults.parent.mkdir()
            for platform in ("AIX", "HP-UX", "Solaris"):
                source = ROOT / "01.Unix서버" / platform / "U30_check.sh"
                target = workspace / source.relative_to(ROOT)
                target.parent.mkdir(parents=True)
                paths = f"local umask_files=({shlex.quote(str(first))} {shlex.quote(str(second))} {shlex.quote(str(defaults))})"
                fixture, count = re.subn(r"local umask_files=\([\s\S]*?\n    \)", paths, source.read_text())
                self.assertEqual(count, 1)
                target.write_text(fixture, encoding="utf-8")
                for first_value, second_value, defaults_value, expected in (
                    ("", "", "", "MANUAL"),
                    ("umask 022", "umask 027", "", "GOOD"),
                    ("umask 077", "umask 0022 # comment", "", "GOOD"),
                    ("umask 002", "umask 020", "", "VULNERABLE"),
                    ("umask 022", "umask 002", "", "MANUAL"),
                    ("umask 022\numask 002", "", "", "MANUAL"),
                    ("umask 088", "", "", "MANUAL"),
                    ("if false; then\n  umask 002\nfi", "", "", "MANUAL"),
                    ("umask 022", "umask -- \"$MASK\"", "", "MANUAL"),
                    ("", "", "UMASK=0027", "GOOD"),
                    ("", "", "UMASK=0002", "VULNERABLE"),
                    ("umask 022", "", "UMASK=", "MANUAL"),
                ):
                    with self.subTest(platform=platform, first=first_value, second=second_value, defaults=defaults_value):
                        first.write_text(f"{first_value}\n", encoding="utf-8")
                        second.write_text(f"{second_value}\n", encoding="utf-8")
                        defaults.write_text(f"{defaults_value}\n", encoding="utf-8")
                        run = subprocess.run(
                            ["/bin/bash", "-c", 'UNIX_RUNALL_MODE=1 /bin/bash "$1"', "bash", target],
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        report, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                        self.assertEqual(report["final_result"], expected)

    def test_failed_checks_cannot_enter_the_success_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            shutil.copytree(ROOT / "lib", tree / "lib")
            for platform in PLATFORMS:
                with self.subTest(platform=platform):
                    source = ROOT / "01.Unix서버" / platform
                    target = tree / "01.Unix서버" / platform
                    target.mkdir(parents=True)
                    runner, = source.glob("*run_all.sh")
                    shutil.copy(runner, target)
                    scan_options = platform in ("Debian", "RedHat")
                    for number in range(1, 68):
                        if number == 2:
                            continue
                        item_id = f"U-{number:02}"
                        record = json.dumps({
                            "item_id": item_id,
                            "item_name": "Fixture",
                            "final_result": "GOOD",
                            "inspection": {"summary": "Fixture", "status": "GOOD"},
                        }, indent=2)
                        output = "invalid" if number == 3 else record
                        script = f"printf '%s\\n' {shlex.quote(output)}\n"
                        if scan_options:
                            arguments_check = (
                                '[[ $# == 3 && "$1" == / && "$2" == "/srv/test mount" && "$3" == /data ]]'
                                if number == 25 else '[[ $# == 0 ]]'
                            )
                            script = f"{arguments_check} || exit 8\n{script}"
                        if number == 1:
                            script += "exit 7\n"
                        (target / f"U{number:02}_check.sh").write_text(script, encoding="utf-8")

                    run = subprocess.run(
                        ["bash", str(target / runner.name)] +
                        (["--u25-roots", "/srv/test mount", "/data"] if scan_options else []),
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    report_path, = (target / "results").glob("*/*.json")
                    report = json.loads(report_path.read_text(encoding="utf-8"))
                    self.assertEqual(report["error_items"], 3)
                    self.assertEqual(
                        [entry["item_id"] for entry in report["execution_errors"]],
                        ["U-01", "U-02", "U-03"],
                    )
                    self.assertEqual(report["good_items"], 64)
                    self.assertEqual(
                        [item["item_id"] for item in report["items"]],
                        [f"U-{number:02}" for number in range(4, 68)],
                    )

    def test_no_successful_checks_still_produce_a_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary)
            shutil.copytree(ROOT / "lib", tree / "lib")
            for platform in PLATFORMS:
                with self.subTest(platform=platform):
                    source = ROOT / "01.Unix서버" / platform
                    target = tree / "01.Unix서버" / platform
                    target.mkdir(parents=True)
                    runner, = source.glob("*run_all.sh")
                    shutil.copy(runner, target)
                    run = subprocess.run(
                        ["bash", str(target / runner.name)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    reports = list((target / "results").glob("*/*.json"))
                    self.assertEqual(len(reports), 1, run.stdout + run.stderr)
                    report = json.loads(reports[0].read_text(encoding="utf-8"))
                    self.assertEqual(report["error_items"], 67)
                    self.assertEqual(report["items"], [])
                    self.assertEqual(
                        [entry["item_id"] for entry in report["execution_errors"]],
                        [f"U-{number:02}" for number in range(1, 68)],
                    )
