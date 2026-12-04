import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OracleApplicabilityTests(unittest.TestCase):
    def test_mssql_only_items_need_no_oracle_connection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "08.DBMS/Oracle"
            directory.mkdir(parents=True)
            shutil.copytree(ROOT / "lib", root / "lib")
            for number in (16, 23, 24):
                with self.subTest(number=number):
                    name = f"D{number}_check.sh"
                    script = directory / name
                    shutil.copy2(ROOT / "08.DBMS/Oracle" / name, script)
                    result = subprocess.run(
                        ["bash", str(script)], env={"PATH": "/usr/bin:/bin", "DBMS_RUNALL_MODE": "1"},
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True,
                    )
                    report = json.loads(result.stdout)
                    self.assertEqual(report["item_id"], f"D-{number}")
                    self.assertEqual(report["final_result"], "N/A")
