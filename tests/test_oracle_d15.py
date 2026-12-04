import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleListenerFileTests(unittest.TestCase):
    def test_listener_restriction_requires_matching_configuration_and_start_time(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "08.DBMS/Oracle"
            directory.mkdir(parents=True)
            script = directory / "D15_check.sh"
            shutil.copy2(ROOT / "08.DBMS/Oracle/D15_check.sh", script)
            shutil.copytree(ROOT / "lib", root / "lib")
            config = root / "listener.ora"
            mock = root / "lsnrctl"
            mock.write_text(
                '#!/bin/sh\nprintf "Alias LISTENER\\nListener Parameter File   %s\\n" "$TEST_CONFIG"\n'
                'if [ -n "$TEST_LOG" ]; then printf "Listener Log File   %s\\n" "$TEST_LOG"; fi\n'
                'if [ -n "$TEST_START" ]; then printf "Start Date   %s\\n" "$TEST_START"; fi\n'
                'exit 0\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                   "DBMS_RUNALL_MODE": "1", "TEST_CONFIG": str(config),
                   "TEST_LOG": "", "TEST_START": "01-JAN-2020 00:00:00", "TZ": "UTC",
                   "CIIP_ORACLE_LISTENER": "LISTENER"}
            for text, modified, verdict in (
                ("# ADMIN_RESTRICTIONS_LISTENER=ON\nADMIN_RESTRICTIONS_OTHER=ON\n", 1577836799, "VULNERABLE"),
                ("ADMIN_RESTRICTIONS_LISTENER=OFF\n", 1577836801, "MANUAL"),
                (" admin_restrictions_listener = on # comment\n", 1577836799, "MANUAL"),
                ("ADMIN_RESTRICTIONS_LISTENER=ON\nADMIN_RESTRICTIONS_LISTENER=OFF\n", 1577836799, "MANUAL"),
                ("IFILE=extra.ora\n", 1577836799, "MANUAL"),
            ):
                with self.subTest(config=text):
                    config.write_text(text, encoding="utf-8")
                    config.chmod(0o646)
                    os.utime(config, (modified, modified))
                    run = subprocess.run(["bash", str(script)], env=env, text=True,
                                         capture_output=True, check=True)
                    self.assertEqual(json.loads(run.stdout)["final_result"], verdict)

            log = root / "listener.log"
            log.touch()
            (root / "tnslsnr").symlink_to(shutil.which("bash"))
            stat = root / "stat"
            stat.write_text(
                '#!/bin/sh\ncase "$2" in\n'
                '  "%a %u") printf "640 0\\n";;\n'
                '  "%u") printf "0\\n";;\n'
                f'  *) exec "{shutil.which("stat")}" "$@";;\n'
                'esac\n',
                encoding="utf-8",
            )
            stat.chmod(0o755)
            env.update(TEST_LOG=str(log), TEST_START="01-JAN-2020 00:00:00", TZ="UTC")
            config.write_text("ADMIN_RESTRICTIONS_LISTENER=ON\n", encoding="utf-8")
            for modified, verdict in (
                (1577836799, "GOOD"),
                (1577836800, "MANUAL"),
                (1577836801, "MANUAL"),
            ):
                with self.subTest(config_modified=modified):
                    os.utime(config, (modified, modified))
                    run = subprocess.run(["bash", str(script)], env=env, text=True,
                                         capture_output=True, check=True)
                    self.assertEqual(json.loads(run.stdout)["final_result"], verdict)
