import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "01.Unix서버/Solaris/U13_check.sh"


class SolarisPasswordAlgorithmTests(unittest.TestCase):
    def test_reads_default_and_allowed_algorithms(self):
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.conf"
            for settings, expected in (
                ("#CRYPT_DEFAULT=1\nCRYPT_DEFAULT=6\nCRYPT_ALGORITHMS_ALLOW=5,6\n", "GOOD"),
                ("CRYPT_DEFAULT=6\nCRYPT_ALGORITHMS_ALLOW=1,5,6\n", "MANUAL"),
                ("CRYPT_DEFAULT=__unix__\n", "VULNERABLE"),
                ("CRYPT_DEFAULT=6\n", "MANUAL"),
                ("CRYPT_DEFAULT=6\nCRYPT_DEFAULT=1\n", "MANUAL"),
                ("# no configuration\n", "MANUAL"),
            ):
                with self.subTest(settings=settings):
                    policy.write_text(settings)
                    result = subprocess.check_output(
                        ["bash", CHECK],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1",
                             "CIIP_SOLARIS_CRYPT_POLICY_FILE": str(policy)},
                        text=True,
                    )
                    self.assertEqual(json.loads(result)["final_result"], expected)

    def test_reads_online_account_policy_properties(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            svcs = root / "svcs"
            svcs.write_text("#!/bin/sh\nprintf 'online\\n'\n")
            svcprop = root / "svcprop"
            svcprop.write_text(
                "#!/bin/sh\n"
                'case "$2" in\n'
                "  config/etc_default_passwd/disabled) printf 'false\\n' ;;\n"
                "  password/crypt/default) printf '6\\n' ;;\n"
                "  password/crypt/algorithms_allow) printf '5 6\\n' ;;\n"
                "  *) exit 1 ;;\n"
                "esac\n"
            )
            svcs.chmod(0o755)
            svcprop.chmod(0o755)
            result = subprocess.check_output(
                ["bash", CHECK],
                env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                     "UNIX_RUNALL_MODE": "1", "CIIP_SOLARIS_CRYPT_POLICY_FILE": ""},
                text=True,
            )
            self.assertEqual(json.loads(result)["final_result"], "GOOD")
