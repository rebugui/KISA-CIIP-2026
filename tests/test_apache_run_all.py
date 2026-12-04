import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = Path("03.웹서버/Apache")
RUNNER = "03.웹서버_Apache_run_all.sh"


class ApacheRunnerTests(unittest.TestCase):
    def test_forwards_saved_evidence_in_combined_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / PLATFORM
            directory.mkdir(parents=True)
            shutil.copy2(ROOT / PLATFORM / RUNNER, directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            headers = root / "site evidence.headers"
            headers.write_text("HTTP/1.1 200 OK\nServer: Apache\n\nHTTP/1.1 404 Not Found\nServer: Apache\n\n")
            arguments = root / "arguments.json"
            arguments.write_text(json.dumps({
                "WEB-08": ["1024", "UNKNOWN"],
                "WEB-16": [str(headers)],
            }))
            for number in range(1, 27):
                name = f"WEB{number:02}_check.sh"
                if number in {8, 16}:
                    shutil.copy2(ROOT / PLATFORM / name, directory)
                    continue
                record = {"item_id": f"WEB-{number:02}", "final_result": "N/A", "inspection": {"status": "N/A"}}
                (directory / name).write_text(
                    "echo 'legacy diagnostic message'\n"
                    f"cat <<'RESULT'\n{json.dumps(record, indent=2)}\nRESULT\n",
                )
            result = subprocess.run(
                ["bash", str(directory / RUNNER)],
                env={
                    **os.environ,
                    "CIIP_APACHE_DOWNLOAD_LIMIT": "LIMITED",
                    "CIIP_RUN_ALL_ARGUMENTS": str(arguments),
                },
                capture_output=True, text=True, check=True,
            )
            report, = (directory / "results").rglob("*.json")
            records = json.loads(report.read_text())["items"]
            self.assertEqual(len(records), 26, result.stderr)
            verdicts = {record["item_id"]: record["final_result"] for record in records}
            self.assertEqual(verdicts["WEB-08"], "MANUAL")
            self.assertEqual(verdicts["WEB-16"], "GOOD")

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
