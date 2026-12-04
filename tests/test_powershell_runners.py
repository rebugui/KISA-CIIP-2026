import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for runner checks")
class PowerShellRunnerTests(unittest.TestCase):
    def test_child_failures_are_reported_without_stopping_later_checks(self):
        scenarios = (
            ("02.Windows서버", "W", 64),
            ("07.PC", "P", 18),
            ("03.웹서버/IIS", "WEB", 26),
            ("08.DBMS/MSSQL", "D", 26),
        )
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            shutil.copytree(ROOT / "lib", workspace / "lib")
            for directory, prefix, total in scenarios:
                with self.subTest(directory=directory):
                    source = ROOT / directory
                    target = workspace / directory
                    target.mkdir(parents=True)
                    runner, = source.glob("*run_all.ps1")
                    shutil.copy(runner, target)

                    expected = {}
                    for number in range(1, total + 1):
                        item_id = f"{prefix}-{number:02}"
                        if prefix == "P" and number > 4 and number % 2 == 0:
                            item_id = f"PC-{number:02}"
                        expected[item_id] = "ERROR" if number <= 4 else "GOOD"
                        if number == 2:
                            continue
                        record = json.dumps({
                            "item_id": item_id,
                            "item_name": "Fixture",
                            "final_result": "GOOD",
                            "inspection": {"summary": "Fixture", "status": "취약" if number == 4 else "양호"},
                        })
                        output = "'invalid'\n" if number == 3 else f"'{record}'\n"
                        if number == 1:
                            output += "exit 7\n"
                        path = target / f"{prefix}{number:02}_check.ps1"
                        path.write_text(output, encoding="utf-8")

                    run = subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-File", str(target / runner.name)],
                        capture_output=True, text=True, timeout=45,
                    )
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    reports = list((target / "results").glob("*/*.json"))
                    self.assertEqual(len(reports), 1, run.stdout + run.stderr)
                    result = json.loads(reports[0].read_text(encoding="utf-8-sig"))
                    self.assertEqual(result["total_items"], total)
                    self.assertEqual(result["error_items"], 4)
                    errors = result["execution_errors"]
                    self.assertEqual([entry["item_id"] for entry in errors],
                                     [f"{prefix}-{number:02}" for number in range(1, 5)])
                    self.assertTrue(all(entry["reason"] for entry in errors))
                    self.assertIn("inspection.status", errors[3]["reason"])
                    self.assertEqual(result["good_items"], total - 4)
                    self.assertEqual(len(result["items"]), total)
                    self.assertEqual(
                        {item["item_id"]: item["final_result"] for item in result["items"]},
                        expected,
                    )
