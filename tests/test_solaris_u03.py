import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "01.Unix서버/Solaris/U03_check.sh"


class SolarisAccountLockTests(unittest.TestCase):
    def test_file_policy_requires_locking_and_valid_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            login, policy, users = (root / name for name in ("login", "policy.conf", "user_attr"))
            for retries, locking, overrides, expected in (
                ("RETRIES=10\n", "LOCK_AFTER_RETRIES=YES\n", "", "GOOD"),
                ("RETRIES=11\n", "LOCK_AFTER_RETRIES=YES\n", "", "VULNERABLE"),
                ("RETRIES=4\n", "LOCK_AFTER_RETRIES=NO\n", "", "VULNERABLE"),
                ("#RETRIES=5\n", "LOCK_AFTER_RETRIES=YES\n", "", "GOOD"),
                ("RETRIES=0\n", "LOCK_AFTER_RETRIES=YES\n", "", "VULNERABLE"),
                ("RETRIES=3\nRETRIES=4\n", "LOCK_AFTER_RETRIES=YES\n", "", "MANUAL"),
                ("RETRIES=4\n", "LOCK_AFTER_RETRIES=YES\n", "ops::::lock_after_retries=no\n", "MANUAL"),
                ("RETRIES=4\n", "#LOCK_AFTER_RETRIES=YES\n", "", "VULNERABLE"),
            ):
                with self.subTest(retries=retries, locking=locking, overrides=overrides):
                    login.write_text(retries)
                    policy.write_text(locking)
                    users.write_text(overrides)
                    proc = subprocess.run(
                        ["bash", CHECK],
                        env={**os.environ, "UNIX_RUNALL_MODE": "1",
                             "CIIP_SOLARIS_LOGIN_DEFAULTS_FILE": str(login),
                             "CIIP_SOLARIS_SECURITY_POLICY_FILE": str(policy),
                             "CIIP_SOLARIS_USER_ATTR_FILE": str(users)},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], expected)

    def test_online_smf_overrides_file_defaults(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            svcs, svcprop, users = (root / name for name in ("svcs", "svcprop", "user_attr"))
            svcs.write_text("#!/bin/sh\nprintf 'online\\n'\n")
            svcprop.write_text(
                "#!/bin/sh\n"
                'case "$2" in\n'
                "  config/etc_default_login/disabled) printf 'false\\n' ;;\n"
                "  login_policy/lock_after_retries) printf 'yes\\n' ;;\n"
                '  login_policy/retries) printf "%s\\n" "$RETRIES" ;;\n'
                "  *) exit 1 ;;\n"
                "esac\n"
            )
            svcs.chmod(0o755)
            svcprop.chmod(0o755)
            users.write_text("")
            for retries, expected in (("3", "GOOD"), ("15", "VULNERABLE"), ("", "MANUAL")):
                with self.subTest(retries=retries):
                    proc = subprocess.run(
                        ["bash", CHECK],
                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "UNIX_RUNALL_MODE": "1", "RETRIES": retries,
                             "CIIP_SOLARIS_LOGIN_DEFAULTS_FILE": "",
                             "CIIP_SOLARIS_SECURITY_POLICY_FILE": "",
                             "CIIP_SOLARIS_USER_ATTR_FILE": str(users)},
                        capture_output=True, text=True, check=True,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], expected)
