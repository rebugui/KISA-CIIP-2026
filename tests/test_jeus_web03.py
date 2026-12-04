import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "03.웹서버/JEUS/WEB03_check.sh"


class JeusPasswordFilePermissionsTests(unittest.TestCase):
    def run_check(self, directory, expect_run_all=True):
        workspace = directory.parent
        script = workspace / SCRIPT.relative_to(ROOT)
        script.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SCRIPT, script)
        shutil.copytree(ROOT / "lib", workspace / "lib", dirs_exist_ok=True)
        env = {**os.environ, "CIIP_JEUS_SECURITY_DIR": str(directory)}
        env.update(
            UNIX_RUNALL_MODE="0", PC_RUNALL_MODE="0", DBMS_RUNALL_MODE="0",
            WS_RUNALL_MODE=str(int(expect_run_all)),
        )
        process = subprocess.run(
            ["bash", str(script)],
            cwd=workspace,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        if expect_run_all:
            return json.loads(process.stdout)

        results = list(script.parent.glob("results/*/*.json"))
        self.assertEqual(len(results), 1)
        self.assertEqual(len(list(script.parent.glob("results/*/*.txt"))), 1)
        return json.loads(results[0].read_text(encoding="utf-8"))

    def test_permissions_and_incomplete_evidence(self):
        for accounts, policies, expected in (
            (0o600, 0o400, "GOOD"),
            (0o601, 0o600, "VULNERABLE"),
            (0o064, 0o600, "VULNERABLE"),
            (0o600, 0o700, "VULNERABLE"),
            (0o600, None, "MANUAL"),
            (0o640, None, "VULNERABLE"),
        ):
            with self.subTest(accounts=accounts, policies=policies):
                with tempfile.TemporaryDirectory() as temporary:
                    directory = Path(temporary) / "security dir"
                    directory.mkdir()
                    for name, mode in (("accounts.xml", accounts), ("policies.xml", policies)):
                        if mode is None:
                            continue
                        path = directory / name
                        path.write_text("fixture-secret", encoding="utf-8")
                        path.chmod(mode)

                    result = self.run_check(directory)
                    self.assertEqual(result["item_id"], "WEB-03")
                    self.assertEqual(result["final_result"], expected)
                    self.assertNotIn("fixture-secret", json.dumps(result))

    def test_symlink_does_not_produce_a_pass(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "security"
            directory.mkdir()
            target = directory / "accounts.xml"
            target.touch(mode=0o600)
            (directory / "policies.xml").symlink_to(target)
            self.assertEqual(self.run_check(directory)["final_result"], "MANUAL")

    def test_individual_and_batch_output_agree(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "security"
            directory.mkdir()
            (directory / "accounts.xml").touch(mode=0o600)
            (directory / "policies.xml").touch(mode=0o600)

            batch = self.run_check(directory)
            individual = self.run_check(directory, expect_run_all=False)
            for key in ("item_id", "final_result", "inspection", "guideline"):
                self.assertEqual(batch[key], individual[key])
