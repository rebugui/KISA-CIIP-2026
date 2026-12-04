import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = Path("08.DBMS/Oracle")
RUNNER = "08.DBMS_Oracle_run_all.sh"


class OracleRunnerTests(unittest.TestCase):
    def test_success_without_a_verdict_fails_the_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / PLATFORM
            directory.mkdir(parents=True)
            shutil.copy2(ROOT / PLATFORM / RUNNER, directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            for number in range(1, 27):
                record = {
                    "item_id": f"D-{number:02}", "item_name": "fixture",
                    "final_result": "N/A", "inspection": {"summary": "fixture"},
                }
                output = json.dumps(record, indent=2) if number != 11 else "no verdict"
                (directory / f"D{number:02}_check.sh").write_text(
                    f"cat <<'RESULT'\n{output}\nRESULT\n", encoding="utf-8",
                )
            result = subprocess.run(
                ["bash", str(directory / RUNNER)], capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("D-11", result.stderr)
            self.assertTrue(list((directory / "results").rglob("*.json")), result.stderr)
            report, = (directory / "results").rglob("*.json")
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["not_applicable_items"], 25)
            self.assertEqual(data["error_items"], 1)
