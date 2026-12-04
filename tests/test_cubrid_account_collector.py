from itertools import product
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


COLLECTOR = Path(__file__).resolve().parents[1] / "08.DBMS/CUBRID/collect_account_evidence.sh"


class CubridAccountCollectorTests(unittest.TestCase):
    def test_chooses_the_catalog_layout_and_rejects_partial_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            csql = root / "csql"
            csql.write_text(
                '#!/bin/bash\n'
                'while (( $# )); do\n'
                '    case "$1" in\n'
                '        -c)\n'
                '            case "$2" in\n'
                '                "SELECT attr_name "*) printf "%s" "$TEST_CATALOG"; exit 0 ;;\n'
                '                "-- KISA CIIP 2026 CUBRID 10.2 and 11.0 "*) query=account_evidence_legacy.sql ;;\n'
                '                "-- KISA CIIP 2026 CUBRID 11.2 "*) query=account_evidence_11_2.sql ;;\n'
                '                "-- KISA CIIP 2026 CUBRID account "*) query=account_evidence.sql ;;\n'
                '                *) exit 2 ;;\n'
                '            esac\n'
                '            [[ -t 0 ]] || exit 2; break ;;\n'
                '        -i) [[ ! -t 0 ]] || exit 2; query="${2##*/}"; break ;;\n'
                '    esac\n'
                '    shift\n'
                'done\n'
                '[[ -n "$query" ]] || exit 2\n'
                'printf "%s" "$query" > "$TEST_TRACE"\n'
                'printf "%s" "$TEST_ROWS"\n',
                encoding="utf-8",
            )
            csql.chmod(0o755)
            trace = root / "query"
            complete = (
                "D-01\tDBA\tNO_PASSWORD\nD-01\tPUBLIC\tNO_PASSWORD\n"
                "D-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\nD-04\tDBA\tREVIEW_DBA_AUTHORIZATION\n"
                "D-02\tPUBLIC\tREVIEW_ACCOUNT_NECESSITY\nD-02\tACCOUNT_COUNT\t2\n"
                "D-04\tACCOUNT_COUNT\t1\n"
                "D-18\tPUBLIC_DBA_ROLE\t0\nD-18\tPUBLIC_TABLE_GRANTS\t0\n"
            )
            public_admin = complete.replace(
                "D-04\tACCOUNT_COUNT\t1",
                "D-04\tPUBLIC\tREVIEW_DBA_AUTHORIZATION\nD-04\tACCOUNT_COUNT\t2",
            )
            cases = (
                ("class_name\nowner_name\n", public_admin, "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete.replace("PUBLIC_DBA_ROLE\t0", "PUBLIC_DBA_ROLE\t1"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", public_admin.replace("PUBLIC_DBA_ROLE\t0", "PUBLIC_DBA_ROLE\t1"),
                 "account_evidence_11_2.sql", 0),
                ("class_name\n", complete, "account_evidence_legacy.sql", 0),
                ("class_name\nowner_name\n", complete, "account_evidence_11_2.sql", 0),
                ("object_name\nobject_type\nowner_name\n", complete, "account_evidence.sql", 0),
                ("class_name\nowner_name\n", complete.rsplit("D-18", 1)[0], "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete.replace("ACCOUNT_COUNT\t1", "ACCOUNT_COUNT\t2"), "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete + "unexpected output\n", "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete.replace("NO_PASSWORD", "UNEXPECTED"), "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete.replace("PUBLIC_TABLE_GRANTS\t0", "PUBLIC_TABLE_GRANTS\t-1"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n", complete.replace("PUBLIC_DBA_ROLE\t0", "PUBLIC_DBA_ROLE\t2"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n",
                 complete.replace("D-02\tPUBLIC\tREVIEW_ACCOUNT_NECESSITY\nD-02\tACCOUNT_COUNT\t2",
                                  "D-02\tACCOUNT_COUNT\t1"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n",
                 complete.replace("D-04\tDBA\tREVIEW_DBA_AUTHORIZATION", "D-04\tEXTRA\tREVIEW_DBA_AUTHORIZATION"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n",
                 complete.replace("PUBLIC_DBA_ROLE\t0", "PUBLIC_DBA_ROLE\t-1")
                         .replace("PUBLIC_TABLE_GRANTS\t0", "PUBLIC_TABLE_GRANTS\t-1"),
                 "account_evidence_11_2.sql", 0),
                ("class_name\nowner_name\n",
                 complete.replace("D-02\tACCOUNT_COUNT\t2",
                                  "D-02\tDBA\tREVIEW_ACCOUNT_NECESSITY\nD-02\tACCOUNT_COUNT\t3"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n",
                 complete.replace("D-04\tACCOUNT_COUNT\t1",
                                  "D-04\tDBA\tREVIEW_DBA_AUTHORIZATION\nD-04\tACCOUNT_COUNT\t2"),
                 "account_evidence_11_2.sql", 1),
                ("class_name\nowner_name\n",
                 complete.replace("D-04\tACCOUNT_COUNT\t1",
                                  "D-04\tEXTRA\tREVIEW_DBA_AUTHORIZATION\nD-04\tACCOUNT_COUNT\t2"),
                 "account_evidence_11_2.sql", 1),
                ("unknown_column\n", complete, None, 1),
                ("class_name\nERROR: catalog query failed\n", complete, None, 1),
                ("class_name\nclass_name\n", complete, None, 1),
            )
            terminal_master, terminal_input = os.openpty()
            self.addCleanup(os.close, terminal_master)
            self.addCleanup(os.close, terminal_input)
            for (catalog, rows, query, status), terminal in product(cases, (False, True)):
                with self.subTest(catalog=catalog, status=status, terminal=terminal):
                    trace.unlink(missing_ok=True)
                    run = subprocess.run(
                        ["bash", str(COLLECTOR), "ciiptest"],
                        env={"PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "TEST_CATALOG": catalog, "TEST_ROWS": rows, "TEST_TRACE": str(trace)},
                        stdin=terminal_input if terminal else subprocess.DEVNULL,
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(run.returncode, status, run.stderr)
                    self.assertEqual(run.stdout, "" if status else "CIIP-CUBRID\tTARGET\tciiptest\n" + rows)
                    self.assertEqual(trace.read_text(encoding="utf-8") if trace.exists() else None, query)
