import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLATFORM = Path("08.DBMS/MSSQL")
RUNNER = "08.DBMS_MSSQL_run_all.sh"


class MssqlRunnerTests(unittest.TestCase):
    def test_database_scoped_checks_use_batch_target_and_allow_explicit_override(self):
        with tempfile.TemporaryDirectory() as temporary:
            client = Path(temporary) / "sqlcmd"
            client.write_text(
                '#!/bin/bash\n'
                'while (( $# )); do\n'
                '    case "$1" in\n'
                '        -d) database=$2; shift ;;\n'
                '        -Q) query=$2; shift ;;\n'
                '    esac\n'
                '    shift\n'
                'done\n'
                'case "$database" in\n'
                '    master) count=0 ;;\n'
                '    "CIIP Audit Scope") count=1 ;;\n'
                '    *) exit 1 ;;\n'
                'esac\n'
                'case "$query" in\n'
                '    *CIIP:D18:*) printf "CIIP:D18:%s:0:0:END\\n" "$count" ;;\n'
                '    *CIIP:D26:*) printf "CIIP:D26:1:1:1:0:%s:1:END\\n" "$count" ;;\n'
                'esac\n'
            )
            client.chmod(0o755)
            env = {**os.environ, "PATH": f"{temporary}{os.pathsep}{os.environ['PATH']}",
                   "DBMS_RUNALL_MODE": "1"}
            for item, label in (("D18", "사용자 개체·열"), ("D26", "선택한 DB의 활성 감사 사양")):
                for configured, args, count in (
                    ("", [], 0),
                    ("CIIP Audit Scope", [], 1),
                    ("CIIP Audit Scope", ["master"], 0),
                    ("master", ["CIIP Audit Scope"], 1),
                ):
                    with self.subTest(item=item, configured=configured, args=args):
                        result = subprocess.check_output(
                            ["bash", ROOT / PLATFORM / f"{item}_check.sh", *args],
                            env={**env, "CIIP_MSSQL_DATABASE": configured}, text=True, timeout=10,
                        )
                        evidence = json.loads(result)["command_result"]
                        unit = "건" if item == "D18" else "개"
                        self.assertIn(f"{label} {count}{unit}", evidence)
                        if item == "D26":
                            self.assertIn("실행 중 필터 적용 감사 1개", evidence)

    @unittest.skipUnless(os.name == "posix" and os.uname().sysname == "Linux", "GNU stat is required")
    def test_d14_inspects_config_ancestors_from_environment(self):
        with tempfile.TemporaryDirectory() as temporary:
            ancestor = Path(temporary).resolve() / "server"
            config_dir = ancestor / "config"
            config_dir.mkdir(parents=True)
            config = config_dir / "mssql.conf"
            config.touch(mode=0o640)
            env = {**os.environ, "CIIP_MSSQL_CONFIG": str(config), "DBMS_RUNALL_MODE": "1"}
            for mode, expected in (
                (0o755, "MANUAL"), (0o756, "MANUAL"), (0o757, "VULNERABLE"),
                (0o777, "VULNERABLE"), (0o1777, "MANUAL"),
            ):
                with self.subTest(mode=oct(mode)):
                    ancestor.chmod(mode)
                    output = subprocess.check_output(
                        ["bash", ROOT / PLATFORM / "D14_check.sh"], env=env, text=True, timeout=10,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)

    def test_missing_verdict_and_wrong_item_fail_the_run(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / PLATFORM
            directory.mkdir(parents=True)
            shutil.copy2(ROOT / PLATFORM / RUNNER, directory)
            shutil.copytree(ROOT / "lib", root / "lib")
            for number in range(1, 27):
                record = {
                    "item_id": "D-99" if number == 12 else f"D-{number:02}",
                    "item_name": "fixture",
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
            self.assertIn("D-12", result.stderr)
            self.assertTrue(list((directory / "results").rglob("*.json")), result.stderr)
            report, = (directory / "results").rglob("*.json")
            data = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(data["not_applicable_items"], 24)
            self.assertEqual(data["error_items"], 2)
