import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "01.Unix서버/Solaris/U02_check.sh"
COMPLEXITY = "PASSLENGTH=8\nMINUPPER=1\nMINLOWER=1\nMINDIGIT=1\nMINSPECIAL=1\nHISTORY=4\nWHITESPACE=NO\n"


class SolarisPasswordPolicyTests(unittest.TestCase):
    def test_complexity_and_day_or_week_aging(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "passwd"
            days = "MINDAYS=1\nMAXDAYS=90\n"
            for settings, expected in (
                (COMPLEXITY + days, "GOOD"),
                (COMPLEXITY + "MINWEEKS=1\nMAXWEEKS=12\n", "GOOD"),
                (COMPLEXITY + "MINWEEKS=1\nMAXWEEKS=13\n", "VULNERABLE"),
                (COMPLEXITY.replace("MINSPECIAL=1", "MINSPECIAL=0") + days, "VULNERABLE"),
                (COMPLEXITY.replace("HISTORY=4", "HISTORY=3") + days, "VULNERABLE"),
                (COMPLEXITY + days + "MAXWEEKS=12\n", "MANUAL"),
                (COMPLEXITY + days + "PASSLENGTH=10\n", "MANUAL"),
                (COMPLEXITY + days + "MINNONALPHA=1\n", "MANUAL"),
                ("#PASSLENGTH=8\nMAXWEEKS=\nMINWEEKS=\n", "VULNERABLE"),
            ):
                with self.subTest(settings=settings):
                    policy.write_text(settings)
                    proc = subprocess.run(
                        ["bash", CHECK],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1",
                             "CIIP_SOLARIS_PASSWORD_DEFAULTS_FILE": str(policy)},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], expected)

    def test_online_smf_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            svcs, svcprop = root / "svcs", root / "svcprop"
            svcs.write_text("#!/bin/sh\nprintf 'online\\n'\n")
            svcprop.write_text(
                "#!/bin/sh\n"
                'case "$2" in\n'
                "  config/etc_default_passwd/disabled|password/complexity/whitespace) echo false ;;\n"
                "  password/complexity/passlength) echo 8 ;;\n"
                "  password/complexity/min_nonalpha) echo 0 ;;\n"
                "  password/complexity/min_*|password/aging_defaults/min_days) echo 1 ;;\n"
                "  password/history) echo 4 ;;\n"
                '  password/aging_defaults/max_days) echo "$MAX_DAYS" ;;\n'
                "  *) exit 1 ;;\n"
                "esac\n"
            )
            svcs.chmod(0o755)
            svcprop.chmod(0o755)
            for days, expected in (("90", "GOOD"), ("91", "VULNERABLE")):
                with self.subTest(days=days):
                    proc = subprocess.run(
                        ["bash", CHECK],
                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "UNIX_RUNALL_MODE": "1", "CIIP_SOLARIS_PASSWORD_DEFAULTS_FILE": "",
                             "MAX_DAYS": days},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
