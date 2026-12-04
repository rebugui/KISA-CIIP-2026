import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = Path("03.웹서버/Tomcat")
RUNNER = "03.웹서버_Tomcat_run_all.sh"


class TomcatRunnerTests(unittest.TestCase):
    def test_missing_verdict_and_wrong_item_fail_the_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / PLATFORM
            directory.mkdir(parents=True)
            shutil.copy2(ROOT / PLATFORM / RUNNER, directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            for number in range(1, 27):
                record = {
                    "item_id": "WEB-99" if number == 12 else f"WEB-{number:02}",
                    "item_name": "fixture",
                    "final_result": "N/A", "inspection": {"summary": "fixture"},
                }
                output = json.dumps(record, indent=2) if number != 11 else "no verdict"
                (directory / f"WEB{number:02}_check.sh").write_text(
                    f"cat <<'RESULT'\n{output}\nRESULT\n", encoding="utf-8",
                )
            result = subprocess.run(
                ["bash", str(directory / RUNNER)], capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("WEB-11", result.stderr)
            self.assertIn("WEB-12", result.stderr)
            self.assertTrue(list((directory / "results").rglob("*.json")), result.stderr)
            report, = (directory / "results").rglob("*.json")
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["not_applicable_items"], 24)
            self.assertEqual(data["error_items"], 2)
