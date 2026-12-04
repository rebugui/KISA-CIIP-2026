import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMMON_DB_ITEMS = {
    "D-01", "D-02", "D-03", "D-04", "D-05", "D-06", "D-09", "D-10",
    "D-11", "D-17", "D-18", "D-20", "D-21", "D-25", "D-26",
}
PRODUCTS = {
    ("08.DBMS", "Altibase"): COMMON_DB_ITEMS | {"D-07"},
    ("08.DBMS", "Tibero"): COMMON_DB_ITEMS | {"D-08"},
    ("03.웹서버", "JEUS"): {
        "WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-07", "WEB-08",
        "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-13", "WEB-14",
        "WEB-15", "WEB-16", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
    },
    ("03.웹서버", "WebtoB"): {
        "WEB-04", "WEB-05", "WEB-06", "WEB-07", "WEB-08", "WEB-09",
        "WEB-10", "WEB-11", "WEB-12", "WEB-14", "WEB-16", "WEB-17",
        "WEB-18", "WEB-19", "WEB-20", "WEB-21", "WEB-22", "WEB-24",
        "WEB-25", "WEB-26",
    },
}


class BatchWithoutEvidenceTests(unittest.TestCase):
    def test_every_check_requires_manual_review_without_usable_evidence(self):
        cases = [(category, product, False) for category, product in PRODUCTS]
        cases.append(("03.웹서버", "WebtoB", True))
        for category, product, yaml_evidence in cases:
            expected = PRODUCTS[category, product]
            with self.subTest(product=product, yaml_evidence=yaml_evidence), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                relative = Path(category) / product
                destination = root / relative
                shutil.copytree(ROOT / relative, destination, ignore=shutil.ignore_patterns("results"))
                shutil.copytree(ROOT / "lib", root / "lib")
                runner = destination / f"{category}_{product}_run_all.sh"
                env = {"PATH": os.environ["PATH"], "HOME": temporary, "TMPDIR": temporary}
                if yaml_evidence:
                    config = root / "webtob-config.yaml"
                    config.write_text(
                        'node:\n  note: |\n    *NODE app\n    UpperDirRestrict=Y\n    Options="-Indexes"\n',
                        encoding="utf-8",
                    )
                    config_items = ("04", "05", "06", "08", "10", "11", "12", "17", "18", "19", "20")
                    arguments = root / "arguments.json"
                    arguments.write_text(json.dumps({f"WEB-{item}": [str(config)] for item in config_items}))
                    env["CIIP_RUN_ALL_ARGUMENTS"] = str(arguments)
                run = subprocess.run(
                    ["bash", str(runner)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(run.returncode, 0, run.stderr)
                report, = destination.glob("results/*/*_all_results_*.json")
                data = json.loads(report.read_text(encoding="utf-8"))
                self.assertEqual(data["error_items"], 0)
                self.assertEqual(data["manual_items"], len(expected))
                self.assertEqual(len(data["items"]), len(expected))
                self.assertEqual({row["item_id"] for row in data["items"]}, expected)
                self.assertTrue(all(row["final_result"] == "MANUAL" for row in data["items"]))
