import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VendorDbmsPatchTests(unittest.TestCase):
    def test_altibase_distinguishes_installed_and_running_build_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            binary = home / "bin" / "altibase"
            binary.parent.mkdir()
            binary.write_text('#!/bin/sh\nprintf "version 7.2.0.0.0\\n"\n')
            binary.chmod(0o755)
            evidence = home / "running.txt"
            for rows, actual, summary in (
                ("CIIP:D25:RUNNING:7.2.0.0.0:END\n", "7.2.0.0.0", "일치"),
                ("\ufeffCIIP:D25:RUNNING:7.2.0.0.0:END\n", "7.2.0.0.0", "일치"),
                ("\ufeff[ERR-12345 : failed]\nCIIP:D25:RUNNING:7.2.0.0.0:END\n", None, "증적을 다시"),
                ("CIIP:D25:RUNNING:7.3.0.2.0:END\n", "7.3.0.2.0", "서로 다릅니다"),
                ("CIIP:D25:RUNNING:7.2.0.0.0\n", None, "증적을 다시"),
                ("CIIP:D25:RUNNING:7.2.0.0.0:END\n[ERR-12345 : failed]\n", None, "증적을 다시"),
                ("CIIP:D25:RUNNING:7.2.0.0.0:END\nCIIP:D25:RUNNING:7.2.0.0.0:END\n", None, "증적을 다시"),
            ):
                with self.subTest(rows=rows):
                    evidence.write_text(rows)
                    run = subprocess.run(
                        ["bash", ROOT / "08.DBMS/Altibase/D25_check.sh"], check=True,
                        env={**os.environ, "ALTIBASE_HOME": str(home), "DBMS_RUNALL_MODE": "1",
                             "CIIP_ALTIBASE_RUNNING_BUILD_EVIDENCE": str(evidence)},
                        text=True, capture_output=True, timeout=10,
                    )
                    report = json.loads(run.stdout)
                    self.assertEqual(report["final_result"], "MANUAL")
                    self.assertIn(summary, report["inspection"]["summary"])
                    expected = "7.2.0.0.0" if actual is None else f"설치 빌드 7.2.0.0.0\n실행 빌드 {actual}"
                    self.assertEqual(report["command_result"], expected)

    def test_tibero_compares_the_numeric_running_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            binary = home / "bin" / "tbboot"
            binary.parent.mkdir()
            binary.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_OUTPUT"\n')
            binary.chmod(0o755)
            evidence = home / "running.txt"
            banner = "Tibero 7 (DB 7.2.6) Build 322442"
            for installed, rows, actual, summary in (
                (banner, "CIIP:D25:RUNNING:322442:END\n", "322442", "일치"),
                (banner, "\ufeffCIIP:D25:RUNNING:322442:END\n", "322442", "일치"),
                (banner, "\ufeffTBR-1001: failed\nCIIP:D25:RUNNING:322442:END\n", None, "증적을 다시"),
                (banner, "CIIP:D25:RUNNING:322443:END\n", "322443", "서로 다릅니다"),
                (banner, "CIIP:D25:RUNNING:322.442:END\n", None, "증적을 다시"),
                (banner, "CIIP:D25:RUNNING:322442:END\nTBR-1001: failed\n", None, "증적을 다시"),
                ("Tibero 6 (DB 6.0 FS02)", "CIIP:D25:RUNNING:322442:END\n", "322442", "대조할 수 없습니다"),
            ):
                with self.subTest(installed=installed, rows=rows):
                    evidence.write_text(rows)
                    run = subprocess.run(
                        ["bash", ROOT / "08.DBMS/Tibero/D25_check.sh"], check=True,
                        env={**os.environ, "TB_HOME": str(home), "DBMS_RUNALL_MODE": "1",
                             "TEST_OUTPUT": installed, "CIIP_TIBERO_RUNNING_BUILD_EVIDENCE": str(evidence)},
                        text=True, capture_output=True, timeout=10,
                    )
                    report = json.loads(run.stdout)
                    self.assertEqual(report["final_result"], "MANUAL")
                    self.assertIn(summary, report["inspection"]["summary"])
                    expected = installed if actual is None else f"설치 빌드 {installed}\n실행 빌드 {actual}"
                    self.assertEqual(report["command_result"], expected)

    def test_version_evidence_is_collected_without_a_patch_verdict(self):
        for product, variable, tool, output, expected in (
            ("Altibase", "ALTIBASE_HOME", "altibase", "version 7.1.0.2.5 Linux", "7.1.0.2.5"),
            ("Tibero", "TB_HOME", "tbboot", "Tibero 7 (DB 7.0 FS02) Build 260633",
             "Tibero 7 (DB 7.0 FS02) Build 260633"),
            ("Tibero", "TB_HOME", "tbboot", "Tibero 6   (DB 6.0 FS02)\nLinux ciip-fixture-host",
             "Tibero 6   (DB 6.0 FS02)"),
            ("Tibero", "TB_HOME", "tbboot", "Tibero 7 (DB 7.2.6) Build invalid", ""),
            ("Altibase", "ALTIBASE_HOME", "altibase", "version 7.3.0.2.0\nversion 8.1.0.0.1", ""),
            ("Tibero", "TB_HOME", "tbboot", "Tibero 7 (DB 7.2.6) Build 322442\nTibero 7 (DB 7.2.6) Build 322442",
             "Tibero 7 (DB 7.2.6) Build 322442"),
            ("Tibero", "TB_HOME", "tbboot", "Unrecognized output", ""),
        ):
            with self.subTest(product=product, expected=expected), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("08.DBMS") / product / "D25_check.sh"
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                home = root / "install dir"
                (home / "bin").mkdir(parents=True)
                command = home / "bin" / tool
                command.write_text(
                    '#!/bin/sh\n[ "$1" = -v ] || exit 2\nprintf "%s\\n" "$TEST_OUTPUT"\n'
                )
                command.chmod(0o755)
                proc = subprocess.run(
                    ["bash", str(script)], env={**os.environ, variable: str(home),
                    "DBMS_RUNALL_MODE": "1", "TEST_OUTPUT": output},
                    capture_output=True, check=True, text=True, timeout=10,
                )
                record = json.loads(proc.stdout)
                self.assertEqual(record["item_id"], "D-25")
                self.assertEqual(record["final_result"], "MANUAL")
                self.assertEqual(record["command_result"], expected)

    def test_timed_out_version_command_discards_partial_build(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "product"
            binary = home / "bin" / "altibase"
            binary.parent.mkdir(parents=True)
            binary.write_text('#!/bin/sh\nprintf "version 7.3.0.2.0\\n"\n')
            binary.chmod(0o755)
            timeout = Path(tmp) / "timeout"
            timeout.write_text(
                '#!/bin/sh\n'
                '[ "$1 $2 $3 $5" = "-k 1 8 -v" ] || exit 2\n'
                'touch "$TIMEOUT_MARKER"\n'
                'printf "version 7.3.0.2.0\\n"\n'
                'exit 124\n'
            )
            timeout.chmod(0o755)
            proc = subprocess.run(
                ["bash", ROOT / "08.DBMS/Altibase/D25_check.sh"],
                env={
                    **os.environ,
                    "ALTIBASE_HOME": str(home),
                    "TIMEOUT_MARKER": str(Path(tmp) / "timeout-invoked"),
                    "DBMS_RUNALL_MODE": "1",
                    "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}",
                },
                capture_output=True, check=True, text=True, timeout=5,
            )
            record = json.loads(proc.stdout)
            self.assertEqual(record["final_result"], "MANUAL")
            self.assertEqual(record["command_result"], "")
            self.assertTrue((Path(tmp) / "timeout-invoked").is_file())
