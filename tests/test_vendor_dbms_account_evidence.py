import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorDbmsAccountEvidenceTests(unittest.TestCase):
    def test_complete_unapproved_and_incomplete_evidence(self):
        for product in ("Altibase", "Tibero"):
            with self.subTest(product=product), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                relative = Path("08.DBMS") / product
                shutil.copytree(ROOT / relative, root / relative, ignore=shutil.ignore_patterns("results"))
                shutil.copytree(ROOT / "lib", root / "lib")
                prefix = f"CIIP_{product.upper()}"
                unapproved = "AUDIT|ROLE:DBA:ADMIN" if product == "Tibero" else "OTHER|ROLE:DBA"
                for item, field, approval_env, approved, extra in (
                    ("D02", "ACCOUNT", "APPROVED_ACCOUNTS", ["SYS"], "OTHER"),
                    ("D04", "GRANT", "APPROVED_GRANTS", ["SYS|BUILTIN", "AUDIT|ROLE:DBA"], unapproved),
                ):
                    frame = "D04ADMIN" if item == "D04" else item
                    if product == "Altibase":
                        approved = [*approved, "SYSTEM_|BUILTIN" if item == "D04" else "SYSTEM_"]
                    policy = root / "approved.txt"
                    policy.write_text("\n".join(approved) + "\n", encoding="utf-8")
                    evidence = root / "evidence.txt"
                    env = {**os.environ, "DBMS_RUNALL_MODE": "1",
                           f"{prefix}_{field}_EVIDENCE": str(evidence),
                           f"{prefix}_{approval_env}": str(policy)}
                    cases = [
                        (len(approved), approved, "GOOD"),
                        (len(approved) + 1, [*approved, extra], "VULNERABLE"),
                        (len(approved) + 1, approved, "MANUAL"),
                        (len(approved) + 1, [*approved, approved[0]], "MANUAL"),
                        (1, [extra], "MANUAL"),
                    ]
                    if product == "Altibase":
                        cases.append((len(approved) - 1, approved[:-1], "MANUAL"))
                    for count, records, expected in cases:
                        with self.subTest(product=product, item=item, records=records, count=count):
                            lines = [f"CIIP:{frame}:COUNT:{count}:END"]
                            lines.extend(f"CIIP:{frame}:{field}:{record}:END" for record in records)
                            evidence.write_text("\n".join(lines) + "\n", encoding="utf-8")
                            output = subprocess.check_output(
                                ["bash", str(root / relative / f"{item}_check.sh")],
                                env=env, text=True, timeout=10,
                            )
                            self.assertEqual(json.loads(output)["final_result"], expected)

                    valid = [
                        f"CIIP:{frame}:COUNT:{len(approved)}:END",
                        *(f"CIIP:{frame}:{field}:{entry}:END" for entry in approved),
                    ]
                    for evidence_bom, approval_bom, expected in (
                        ("\ufeff", "", "GOOD"),
                        ("", "\ufeff", "GOOD"),
                        ("\ufeff", "\ufeff", "GOOD"),
                        ("\ufeff\ufeff", "", "MANUAL"),
                    ):
                        with self.subTest(product=product, item=item, evidence_bom=evidence_bom,
                                          approval_bom=approval_bom):
                            evidence.write_bytes((evidence_bom + "\r\n".join(valid) + "\r\n").encode("utf-8"))
                            policy.write_bytes((approval_bom + "\r\n".join(approved) + "\r\n").encode("utf-8"))
                            output = subprocess.check_output(
                                ["bash", str(root / relative / f"{item}_check.sh")],
                                env=env, text=True, timeout=10,
                            )
                            self.assertEqual(json.loads(output)["final_result"], expected)
                    policy.write_text("\n".join(approved) + "\n", encoding="utf-8")
                    for incomplete in (f"CIIP:{frame}:{field}:{extra}", f"CIIP:{frame}:COUNT:", f"CIIP:{frame}"):
                        with self.subTest(product=product, item=item, incomplete=incomplete):
                            evidence.write_text("\n".join([*valid, incomplete]) + "\n", encoding="utf-8")
                            output = subprocess.check_output(
                                ["bash", str(root / relative / f"{item}_check.sh")],
                                env=env, text=True, timeout=10,
                            )
                            report = json.loads(output)
                            self.assertEqual(report["final_result"], "MANUAL")
                            self.assertEqual(report["command_result"], "")

                    if frame != item:
                        evidence.write_text("\n".join(line.replace(frame, item) for line in valid) + "\n")
                        output = subprocess.check_output(
                            ["bash", str(root / relative / f"{item}_check.sh")],
                            env=env, text=True, timeout=10,
                        )
                        self.assertEqual(json.loads(output)["final_result"], "MANUAL")

    def test_client_errors_in_other_catalog_exports(self):
        cases = {
            "D01": ("DEFAULT_ACCOUNT", "CIIP:D01:COUNT:1:END\nCIIP:D01:CHANGED:SYS:END\n"),
            "D03": ("PASSWORD_POLICY", "CIIP:D03:COUNT:1:END\nCIIP:D03:ACCOUNT:SYS:30:VERIFY_POLICY:END\n"),
            "D05": ("PASSWORD_REUSE", "CIIP:D05:COUNT:1:1:0:END\n"),
            "D08": ("PASSWORD_HASH", "CIIP:D08:LEVEL:1:END\nCIIP:D08:COUNT:1:1:0:END\n"),
            "D09": ("LOGIN_LIMIT", "CIIP:D09:COUNT:1:1:0:END\n"),
            "D18": ("PUBLIC_GRANT", "CIIP:D18:COUNT:0:0:END\n"),
        }
        with tempfile.TemporaryDirectory() as directory:
            snapshot = Path(directory) / "evidence"
            approved = Path(directory) / "approved"
            approved.write_text("VERIFY_POLICY\n")
            for vendor, error in (
                ("Altibase", "[ERR-91020 : No Connection State]"),
                ("Tibero", "TBR-7071: Insufficient privileges."),
                ("Tibero", "TBS-70003: Invalid command."),
            ):
                prefix = f"CIIP_{vendor.upper()}"
                for item, (suffix, rows) in cases.items():
                    if item == "D08" and vendor == "Altibase":
                        continue
                    if item == "D01" and vendor == "Altibase":
                        rows = rows.replace("COUNT:1", "COUNT:2") + "CIIP:D01:LOCKED:SYSTEM_:END\n"
                    for content, expected in (
                        (rows, "GOOD"),
                        (rows + error + "\n", "MANUAL"),
                        ("\ufeff" + rows, "GOOD"),
                        ("\ufeff" + error + "\n" + rows, "MANUAL"),
                        (rows + "\ufeff" + error + "\n", "MANUAL"),
                    ):
                        with self.subTest(vendor=vendor, item=item, content=content):
                            snapshot.write_text(content, encoding="utf-8")
                            result = subprocess.check_output(
                                ["bash", ROOT / "08.DBMS" / vendor / f"{item}_check.sh"],
                                env={**os.environ, "DBMS_RUNALL_MODE": "1",
                                     f"{prefix}_{suffix}_EVIDENCE": str(snapshot),
                                     f"{prefix}_PASSWORD_POLICY_MAX_DAYS": "60",
                                     f"{prefix}_PASSWORD_POLICY_APPROVED_FUNCTIONS": str(approved)},
                                text=True, timeout=10,
                            )
                            self.assertEqual(json.loads(result)["final_result"], expected)
