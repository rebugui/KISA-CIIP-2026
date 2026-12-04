import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


LIBRARY = Path(__file__).resolve().parents[1] / "lib" / "result_manager.sh"
SAVE = """
source "$1"
SCRIPT_DIR="$2"
get_hostname() { printf 'test-host'; }
save_dual_result D-14 example manual MANUAL summary evidence command purpose threat good bad fix
verify_result_saved D-14
"""


class ResultManagerTests(unittest.TestCase):
    def test_report_timestamps_use_utc_when_date_lacks_iso_flag(self):
        with tempfile.TemporaryDirectory() as temporary:
            command = [
                "bash", "-c",
                'date() { case "$1" in '
                '-Iseconds) echo "unsupported date option" >&2; return 1 ;; '
                '-u) printf "2026-12-03T16:00:00Z\\n" ;; '
                '*) command date "$@" ;; esac; }; '
                'source "$1"; get_hostname() { printf "test-host"; }; '
                'export UNIX_RUNALL_MODE=1; '
                'record=$(save_dual_result U-01 example manual MANUAL summary evidence '
                'command purpose threat good bad fix); '
                'create_runall_aggregated_results Unix Solaris "$2" 1 "$record"',
                "bash", str(LIBRARY), temporary,
            ]
            result = subprocess.run(command, capture_output=True, text=True, check=True, timeout=15)
            path, = Path(temporary).glob("results/*/*.json")
            report = json.loads(path.read_text())
            self.assertEqual(report["items"][0]["timestamp"], "2026-12-03T16:00:00Z")
            self.assertEqual(report["timestamp"], "2026-12-03T16:00:00Z")
            self.assertNotIn("unsupported date option", result.stderr)

    def test_batch_and_combined_json_preserve_escapes_with_xpg_echo(self):
        with tempfile.TemporaryDirectory() as temporary:
            value = 'first\nsecond\t"quoted"\\path'
            command = [
                "bash", "-c",
                'source "$1"; shopt -s xpg_echo; '
                'get_hostname() { printf "test-host"; }; '
                'export UNIX_RUNALL_MODE=1; '
                'record=$(save_dual_result U-01 example manual MANUAL summary "$3" '
                'command purpose threat good bad fix); '
                'create_runall_aggregated_results Unix Solaris "$2" 1 "$record"',
                "bash", str(LIBRARY), temporary, value,
            ]
            subprocess.run(command, capture_output=True, text=True, check=True)
            path, = Path(temporary).glob("results/*/*.json")
            report = json.loads(path.read_text())
            self.assertEqual(report["items"][0]["command_result"], value)

    def test_json_preserves_quotes_and_control_characters(self):
        value = '증적 "quoted" \\ path\tline\r\nnext\x1b\n'
        command = [
            "bash", "-c",
            'source "$1"; get_hostname() { printf "test-host"; }; '
            'generate_json_content D-14 "$2" manual MANUAL "$2" "$2" command purpose threat good bad fix',
            "bash", str(LIBRARY), value,
        ]
        result = json.loads(subprocess.check_output(command, text=True))
        self.assertEqual(result["item_name"], value)
        self.assertEqual(result["inspection"]["summary"], value)
        self.assertEqual(result["command_result"], value)

    def test_file_storage_and_batch_stdout(self):
        with tempfile.TemporaryDirectory() as temporary:
            results = Path(temporary) / "results"
            results.touch()
            command = ["bash", "-c", SAVE, "bash", str(LIBRARY), temporary]
            env = {"PATH": os.environ["PATH"]}

            batch = subprocess.run(command, env={**env, "DBMS_RUNALL_MODE": "1"},
                                   capture_output=True, text=True, check=True)
            self.assertEqual(batch.stderr, "")
            self.assertEqual(json.loads(batch.stdout)["item_id"], "D-14")
            self.assertTrue(results.is_file())

            failed = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn("결과 파일 저장 확인", failed.stdout)

            results.unlink()
            subprocess.run(command, env=env, capture_output=True, text=True, check=True)
            report, = results.glob("*/*.json")
            self.assertEqual(json.loads(report.read_text(encoding="utf-8"))["final_result"], "MANUAL")
            self.assertIn("D-14", report.with_suffix(".txt").read_text(encoding="utf-8"))
