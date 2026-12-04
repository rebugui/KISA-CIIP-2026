import json
import sys
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from run_all_checks import read_result, run_all


class RunAllJsonTests(unittest.TestCase):
    def test_diagnostics_mode_accepts_one_record_with_unindented_nested_json(self):
        output = 'starting check\n{"item_id":"D-01","final_result":"GOOD","details":\n{"observed":true}}\nfinished\n'
        self.assertEqual(read_result(output, allow_diagnostics=True)["final_result"], "GOOD")

    def test_diagnostics_mode_rejects_multiple_or_ambiguous_records(self):
        valid = '{"item_id":"D-01","final_result":"GOOD"}'
        duplicate = '{"item_id":"D-01","final_result":"VULNERABLE","final_result":"GOOD"}'
        for output in (f"log\n{valid}\n{valid}", f"log\n{duplicate}\n{valid}"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                read_result(output, allow_diagnostics=True)

    def test_timeout_stops_descendants_and_reports_remaining_checks(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / "D01_check.sh").write_text(
                "(sleep 1; touch survived) &\nwait\n", encoding="utf-8",
            )
            valid = {"item_id": "D-02", "final_result": "MANUAL", "inspection": {"status": "수동진단"}}
            (directory / "D02_check.sh").write_text(
                f"printf '%s\\n' '{json.dumps(valid)}'\n", encoding="utf-8",
            )
            with patch("run_all_checks.CHECK_TIMEOUT_SECONDS", 0.3), patch.dict(
                "os.environ", {"CIIP_RUN_ALL_ARGUMENTS": ""},
            ):
                self.assertEqual(run_all(directory, "DBMS", "fixture", ["D-01", "D-02"]), 1)
            report_path, = (directory / "results").glob("*/*.json")
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["total_items"], 2)
            self.assertEqual(report["error_items"], 1)
            self.assertEqual(report["manual_items"], 1)
            self.assertEqual(report["items"], [valid])
            self.assertEqual(report["execution_errors"], [{"item_id": "D-01", "reason": "timed out"}])
            self.assertIn("D-01 ERROR timed out", report_path.with_suffix(".txt").read_text(encoding="utf-8"))
            time.sleep(1.1)
            self.assertFalse((directory / "survived").exists())

    def test_conflicting_status_is_an_execution_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for item_id, status in (("D-01", "취약"), ("D-02", "양호")):
                record = {"item_id": item_id, "final_result": "GOOD", "inspection": {"status": status}}
                script = directory / f"{item_id.replace('-', '')}_check.sh"
                script.write_text(f"printf '%s\\n' '{json.dumps(record)}'\n", encoding="utf-8")
            with patch.dict("os.environ", {"CIIP_RUN_ALL_ARGUMENTS": ""}):
                self.assertEqual(run_all(directory, "DBMS", "fixture", ["D-01", "D-02"]), 1)
            report_path, = (directory / "results").glob("*/*.json")
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["good_items"], 1)
            self.assertEqual(report["error_items"], 1)
            self.assertEqual(report["execution_errors"], [
                {"item_id": "D-01", "reason": "inspection.status does not match final_result"},
            ])
