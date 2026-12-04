import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SqlServerDatabaseScopeTests(unittest.TestCase):
    def test_environment_selects_catalog_and_position_takes_precedence(self):
        with tempfile.TemporaryDirectory() as directory:
            sqlcmd = Path(directory) / "sqlcmd"
            sqlcmd.write_text(
                '#!/bin/bash\n'
                'while [[ $# -gt 1 && "$1" != -d ]]; do shift; done\n'
                '[[ "$1" == -d && "$2" == "$EXPECTED_DATABASE" ]] || exit 2\n'
                'printf "CIIP:D%s:1:1:END\\n" "$ITEM"\n',
                encoding="utf-8",
            )
            sqlcmd.chmod(0o755)
            for item, evidence in (("20", "dbo 이외인 개체 1개"), ("21", "선택한 데이터베이스 1건")):
                script = ROOT / "08.DBMS" / "MSSQL" / f"D{item}_check.sh"
                for arguments, database in (([], "app db"), (["explicit db"], "explicit db")):
                    with self.subTest(item=item, database=database):
                        env = {**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                               "CIIP_MSSQL_DATABASE": "app db", "EXPECTED_DATABASE": database,
                               "ITEM": item, "DBMS_RUNALL_MODE": "1"}
                        output = subprocess.check_output(["bash", script, *arguments], env=env, text=True, timeout=10)
                        result = json.loads(output)
                        self.assertEqual(result["final_result"], "MANUAL")
                        self.assertIn(evidence, result["command_result"])
