import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VendorDbmsLoginLimitTests(unittest.TestCase):
    def test_finite_unlimited_and_incomplete_policies(self):
        for product in ("Altibase", "Tibero"):
            for item, suffix in (("D09", "LOGIN_LIMIT"), ("D05", "PASSWORD_REUSE")):
                self.assert_inventory(product, item, suffix)

    def assert_inventory(self, product, item, suffix):
        for evidence, expected in (
            ("CIIP:D09:COUNT:2:2:0:END\n", "GOOD"),
            ("CIIP:D09:COUNT:2:1:1:END\n", "VULNERABLE"),
            ("CIIP:D09:COUNT:2:1:0:END\n", "MANUAL"),
            ("CIIP:D09:COUNT:2:2:1:END\n", "MANUAL"),
            ("CIIP:D09:COUNT:0:0:0:END\n", "MANUAL"),
            ("CIIP:D09:COUNT:2:2:0:END\nCIIP:D09:COUNT:2:2:0:END\n", "MANUAL"),
        ):
            with self.subTest(product=product, expected=expected), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("08.DBMS") / product / f"{item}_check.sh"
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                snapshot = root / "login_limits.txt"
                snapshot.write_text(evidence.replace("D09", item))
                proc = subprocess.run(
                    ["bash", str(script)],
                    env={**os.environ, "DBMS_RUNALL_MODE": "1",
                         f"CIIP_{product.upper()}_{suffix}_EVIDENCE": str(snapshot)},
                    capture_output=True, check=True, text=True, timeout=10,
                )
                result = json.loads(proc.stdout)
                self.assertEqual(result["item_id"], f"D-{item[1:]}")
                self.assertEqual(result["final_result"], expected)
