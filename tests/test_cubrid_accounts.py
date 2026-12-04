import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CubridAccountPolicyTests(unittest.TestCase):
    def test_cubrid_account_policy(self):
        for item, rows, approved, verdict in (
            ("D-01", "D-01\tDBA\tNO_PASSWORD\n", None, "MANUAL"),
            ("D-01", "D-01\tDBA\tNO_PASSWORD\nD-01\tPUBLIC\tNO_PASSWORD\n", None, "VULNERABLE"),
            ("D-01", "D-01\tDBA\tREVIEW_INITIAL_PASSWORD_AND_POLICY\nD-01\tPUBLIC\tNO_PASSWORD\n", None, "VULNERABLE"),
            ("D-01", "D-01\tDBA\tREVIEW_INITIAL_PASSWORD_AND_POLICY\n"
                     "D-01\tPUBLIC\tREVIEW_INITIAL_PASSWORD_AND_POLICY\n", None, "MANUAL"),
            ("D-02", "D-02\tACCOUNT_COUNT\t2\nD-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\n"
                     "D-02\tPUBLIC\tREVIEW_ACCOUNT_NECESSITY\n", "DBA\nPUBLIC\n", "GOOD"),
            ("D-02", "D-02\tACCOUNT_COUNT\t2\r\nD-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\r\n"
                     "D-02\tPUBLIC\tREVIEW_ACCOUNT_NECESSITY\r\n", "DBA\r\nPUBLIC\r\n", "GOOD"),
            ("D-02", "D-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\n"
                     "D-02\tPUBLIC\tREVIEW_ACCOUNT_NECESSITY\n", "DBA\nPUBLIC\n", "MANUAL"),
            ("D-02", "D-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\n",
                     "DBA\nPUBLIC\n", "MANUAL"),
            ("D-04", "D-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n"
                     "D-04\tEXTRA\tREVIEW_DBA_AUTHORIZATION\n", "DBA\n", "VULNERABLE"),
            ("D-04", "D-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n", None, "MANUAL"),
            ("D-04", "D-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n", "DBA\n", "MANUAL"),
            ("D-04", "D-04\tACCOUNT_COUNT\t1\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n",
                     "DBA\n", "GOOD"),
            ("D-04", "D-04\tACCOUNT_COUNT\t1\r\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\r\n",
                     "DBA\r\n", "GOOD"),
            ("D-04", "D-04\tACCOUNT_COUNT\t1\r\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\r\n",
                     "D\rBA\r\n", "MANUAL"),
            ("D-04", "D-04\tACCOUNT_COUNT\t1\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n",
                     "\ufeffDBA\n", "GOOD"),
            ("D-04", "D-04\tACCOUNT_COUNT\t1\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n",
                     "D\ufeffBA\n", "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t0\nD-18\tPUBLIC_TABLE_GRANTS\t0\n", None, "GOOD"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t0\r\nD-18\tPUBLIC_TABLE_GRANTS\t0\r\n", None, "GOOD"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t0\nD-18\tPUBLIC_TABLE_GRANTS\t0\n"
                     "ERROR: CSQL query failed.\n", None, "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t2\nD-18\tPUBLIC_TABLE_GRANTS\t0\n", None, "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t1\nD-18\tPUBLIC_TABLE_GRANTS\t0\n", None, "VULNERABLE"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t0\nD-18\tPUBLIC_TABLE_GRANTS\t1\n", None, "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t0\n", None, "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t-1\nD-18\tPUBLIC_TABLE_GRANTS\t-1\n", None, "MANUAL"),
            ("D-18", "D-18\tPUBLIC_DBA_ROLE\t-1\nD-18\tPUBLIC_TABLE_GRANTS\t0\n", None, "MANUAL"),
        ):
            with self.subTest(item=item, approved=approved, verdict=verdict):
                with tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    path = Path("08.DBMS/CUBRID") / f"{item.replace('-', '')}_check.sh"
                    script = root / path
                    script.parent.mkdir(parents=True)
                    shutil.copy2(ROOT / path, script)
                    shutil.copytree(ROOT / "lib", root / "lib")
                    evidence = root / "evidence.tsv"
                    evidence.write_text("CIIP-CUBRID\tTARGET\talpha\n" + rows, encoding="utf-8")
                    policy = root / "approved.txt"
                    if approved:
                        policy.write_text(approved, encoding="utf-8")
                    proc = subprocess.run(
                        ["bash", str(script)],
                        env={**os.environ, "DBMS_RUNALL_MODE": "1",
                             "CIIP_CUBRID_ACCOUNT_EVIDENCE": str(evidence),
                             "CIIP_CUBRID_EVIDENCE_TARGET": "alpha",
                             "CIIP_CUBRID_APPROVED_ACCOUNTS": str(policy),
                             "CIIP_CUBRID_APPROVED_DBA_ACCOUNTS": str(policy)},
                        check=True, capture_output=True, text=True, timeout=10,
                    )
                    result = json.loads(proc.stdout)
                    self.assertEqual(result["item_id"], item)
                    self.assertEqual(result["final_result"], verdict)
                    self.assertNotIn("EXTRA", proc.stdout)

    def test_target_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "snapshot.tsv"
            script = ROOT / "08.DBMS/CUBRID/D18_check.sh"
            matching = "CIIP-CUBRID\tTARGET\talpha@localhost\n"
            for header, target, verdict in (
                (matching, "alpha@localhost", "GOOD"),
                ("\ufeff" + matching, "alpha@localhost", "GOOD"),
                ("\ufeffERROR: query failed\n" + matching, "alpha@localhost", "MANUAL"),
                (matching + "\ufeffERROR: query failed\n", "alpha@localhost", "MANUAL"),
                ("\ufeff\ufeff" + matching, "alpha@localhost", "MANUAL"),
                ("CIIP-CUBRID\tTARGET\tbeta@localhost\n", "alpha@localhost", "MANUAL"),
                ("", "alpha@localhost", "MANUAL"),
                (matching * 2, "alpha@localhost", "MANUAL"),
                (matching, "", "MANUAL"),
                ("", "", "MANUAL"),
                (matching * 2, "", "MANUAL"),
                ("CIIP-CUBRID\tTARGET\talpha@@localhost\n", "", "MANUAL"),
                ("CIIP-CUBRID\tUNKNOWN\talpha@localhost\n", "", "MANUAL"),
                ("CIIP-CUBRID\tTARGET\t001\n", "1", "MANUAL"),
                ("CIIP-CUBRID\tTARGET\t001\n", "001", "GOOD"),
            ):
                with self.subTest(header=header, target=target):
                    evidence.write_text(header + "D-18\tPUBLIC_DBA_ROLE\t0\nD-18\tPUBLIC_TABLE_GRANTS\t0\n")
                    result = subprocess.check_output(
                        ["bash", str(script)],
                        env=dict(os.environ, DBMS_RUNALL_MODE="1",
                                 CIIP_CUBRID_ACCOUNT_EVIDENCE=str(evidence),
                                 CIIP_CUBRID_EVIDENCE_TARGET=target),
                        text=True, timeout=10,
                    )
                    self.assertEqual(json.loads(result)["final_result"], verdict)
