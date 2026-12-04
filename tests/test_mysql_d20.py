import json
import os
from pathlib import Path
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "08.DBMS/mysql/D20_check.sh"


class MysqlObjectOwnerApplicabilityTests(unittest.TestCase):
    def test_reports_not_applicable_without_catalog_access(self):
        result = subprocess.check_output(
            ["bash", SCRIPT], text=True, timeout=5,
            env={**os.environ, "DBMS_RUNALL_MODE": "1", "DB_HOST": "127.0.0.1", "DB_PORT": "1"},
        )
        record = json.loads(result)
        self.assertEqual((record["item_id"], record["final_result"]), ("D-20", "N/A"))
