import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorWebWorkerTests(unittest.TestCase):
    def test_web09_effective_uid(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ps = root / "ps"
            ps.write_text(
                '#!/bin/bash\n'
                'case "$*" in *stat=*) printf "%s\\n" "$CIIP_TEST_PS_COMM" ;;\n'
                '*) printf "%s\\n" "$CIIP_TEST_PS_ROWS" ;; esac\n'
            )
            ps.chmod(0o755)
            for vendor, command in (
                ("JEUS", "/opt/jdk/bin/java -Djeus.home=/opt/jeus jeus.server.ServerBootstrapper -server server2"),
                ("JEUS", "/opt/jdk/bin/java -Djeus.home=/opt/jeus jeus.server.admin.MasterServerBootstrapper -server adminServer"),
                ("WebtoB", "/opt/webtob/bin/hth"),
                ("WebtoB", "/opt/webtob/bin/webtob"),
                ("Tomcat", "/opt/jdk/bin/java -Dcatalina.base=/srv/tomcat org.apache.catalina.startup.Bootstrap start"),
            ):
                for uid, approval, expected in (
                    ("0", "", "VULNERABLE"), ("1001", "1001", "GOOD"),
                    ("1001", "1002", "MANUAL"), ("1001", "", "MANUAL"),
                ):
                    with self.subTest(vendor=vendor, command=command, uid=uid, approval=approval):
                        proc = subprocess.run(
                            ["bash", ROOT / "03.웹서버" / vendor / "WEB09_check.sh"],
                            env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "WS_RUNALL_MODE": "1",
                                 "CIIP_TEST_PS_ROWS": f"0 /bin/bash /srv/tomcat/watch.sh\n{uid} {command}",
                                 "CIIP_TEST_PS_COMM": f"0 S bash\n{uid} S {Path(command).name}",
                                 f"CIIP_{vendor.upper()}_SERVICE_UID": approval},
                            capture_output=True, text=True, check=True, timeout=10,
                        )
                        self.assertEqual(json.loads(proc.stdout)["final_result"], expected)

    def test_webtob_engine_identity_and_manager_privilege_separation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ps = root / "ps"
            ps.write_text(
                '#!/bin/bash\n'
                'case "$*" in *stat=*) printf "%s\\n" "$CIIP_TEST_PS_COMM" ;;\n'
                '*) printf "%s\\n" "$CIIP_TEST_PS_COMM" | cut -d " " --complement -f2 ;; esac\n'
            )
            ps.chmod(0o755)
            for rows, expected in (
                ("0 S WebtoB Manager\n1001 Sl WebtoB Engine-0\n1001 Sl WebtoB Engine-1", "GOOD"),
                ("0 S WebtoB Manager\n0 Sl WebtoB Engine-0\n1001 Sl WebtoB Engine-1", "VULNERABLE"),
                ("0 S WebtoB Manager\n1002 Sl WebtoB Engine-0", "MANUAL"),
                ("0 S WebtoB Manager", "MANUAL"),
                ("0 Z WebtoB Engine-0 <defunct>\n1001 Sl WebtoB Engine-1", "GOOD"),
                ("0 S WebtoB Engine-wrapper", "MANUAL"),
                ("0 S WSM\n1001 S HTH", "GOOD"),
                ("0 S WSM\n1001 S hth1\n0 S hth2", "VULNERABLE"),
                ("0 S HTH-wrapper\n0 S WSM", "MANUAL"),
            ):
                with self.subTest(rows=rows):
                    proc = subprocess.run(
                        ["bash", ROOT / "03.웹서버/WebtoB/WEB09_check.sh"],
                        env={**os.environ, "PATH": f"{root}:{os.environ['PATH']}", "WS_RUNALL_MODE": "1",
                             "CIIP_TEST_PS_COMM": rows, "CIIP_WEBTOB_SERVICE_UID": "1001"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
