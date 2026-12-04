import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CUBRID = Path("08.DBMS/CUBRID")
RUNNER = CUBRID / "08.DBMS_CUBRID_run_all.sh"
ITEMS = ("D-01", "D-02", "D-04", "D-07", "D-14", "D-18", "D-25")


class CubridBatchTests(unittest.TestCase):
    def test_invalid_arguments_are_rejected_before_any_check_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            destination = root / CUBRID
            destination.mkdir(parents=True)
            shutil.copy2(ROOT / RUNNER, root / RUNNER)
            shutil.copytree(ROOT / "lib", root / "lib")
            first = destination / "D01_check.sh"
            first.write_text("touch executed\n")
            arguments = root / "arguments.json"
            env = {**os.environ, "CIIP_RUN_ALL_ARGUMENTS": str(arguments)}
            for payload in (
                '{"D-01":["first"],"D-01":["second"]}',
                '{"D-99":[]}',
                '{"D-01":"not an argument list"}',
                r'{"D-01":["\u0000"]}',
            ):
                with self.subTest(payload=payload):
                    arguments.write_text(payload, encoding="utf-8")
                    result = subprocess.run(
                        ["bash", str(root / RUNNER)], env=env, capture_output=True, text=True, timeout=20,
                    )
                    self.assertEqual(result.returncode, 1)
                    self.assertIn("Invalid CIIP_RUN_ALL_ARGUMENTS", result.stderr)
                    self.assertFalse((destination / "executed").exists())
                    self.assertFalse((destination / "results").exists())

    def test_batch_validates_the_full_roster_and_writes_both_formats(self):
        for broken in (False, True):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                destination = root / CUBRID
                destination.mkdir(parents=True)
                shutil.copy2(ROOT / RUNNER, root / RUNNER)
                shutil.copytree(ROOT / "lib", root / "lib")
                for item in ITEMS:
                    script = destination / f"{item.replace('-', '')}_check.sh"
                    record = {"item_id": item, "final_result": "MANUAL", "inspection": {"status": "수동진단"}}
                    script.write_text(f"#!/bin/bash\nprintf '%s\\n' '{json.dumps(record)}'\n")
                first = destination / "D01_check.sh"
                first.write_text('[[ "$#" == 1 && "$1" == "path with spaces" ]] || exit 2\n' + first.read_text())
                arguments = root / "arguments.json"
                arguments.write_text(json.dumps({"D-01": ["path with spaces"]}))
                if broken:
                    (destination / "D02_check.sh").unlink()
                    (destination / "D04_check.sh").write_text("exit 4\n")
                    (destination / "D07_check.sh").write_text("echo invalid\n")
                    (destination / "D14_check.sh").write_text(
                        """echo '{"item_id":"D-14","final_result":"VULNERABLE","final_result":"GOOD"}'\n"""
                    )
                    (destination / "D18_check.sh").write_text(
                        """echo '{"item_id":"D-18","final_result":"GOOD","value":NaN}'\n"""
                    )
                    (destination / "D25_check.sh").write_text(
                        """echo '{"item_id":"D-25","final_result":"GOOD"}'\n"""
                    )
                result = subprocess.run(
                    ["bash", str(root / RUNNER)], capture_output=True, text=True, timeout=20,
                    env={**os.environ, "CIIP_RUN_ALL_ARGUMENTS": str(arguments),
                         "CIIP_CUBRID_EVIDENCE_TARGET": "invalid/path" if broken else "alpha@localhost"},
                )
                self.assertEqual(result.returncode, int(broken), result.stderr)
                report, = destination.glob("results/*/*_all_results_*.json")
                self.assertTrue(report.with_suffix(".txt").is_file())
                data = json.loads(report.read_text())
                if broken:
                    self.assertNotIn("requested_account_evidence_target", data)
                else:
                    self.assertEqual(data["requested_account_evidence_target"], "alpha@localhost")
                self.assertEqual(data["total_items"], len(ITEMS))
                self.assertEqual(data["error_items"], 6 if broken else 0)
                self.assertEqual(
                    [row["item_id"] for row in data["items"]],
                    [item for item in ITEMS if not broken or item not in {"D-02", "D-04", "D-07", "D-14", "D-18", "D-25"}],
                )
                if broken:
                    self.assertIn(
                        {"item_id": "D-25", "reason": "inspection.status does not match final_result"},
                        data["execution_errors"],
                    )
