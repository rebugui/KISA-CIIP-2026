import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "01.Unix서버/Solaris/U07_check.sh"


class SolarisAccountInventoryTests(unittest.TestCase):
    def test_login_history_is_context_and_approval_covers_system_accounts(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            passwd = root / "passwd"
            passwd.write_text(
                "root:x:0:0:Root:/:/bin/bash\n"
                "nobody:x:60001:60001:NFS:/:\n"
                "noaccess:x:60002:60002:OS:/:\n"
                "nobody4:x:65534:65534:NFS:/:\n"
                "staff:x:150:10:Staff:/home/staff:/bin/bash\n"
                "daemon-app:x:1001:10:App:/:/usr/bin/false\n"
            )
            last = root / "last"
            last.write_text("#!/bin/sh\nprintf '%s\\n' 'staff pts/1 Mon Jan 1 10:00'\n")
            last.chmod(0o755)
            approved = root / "approved"
            accounts = "root\nnobody\nnoaccess\nnobody4\nstaff\ndaemon-app\n"
            for policy, expected in ((None, "MANUAL"), (accounts, "GOOD"),
                                     (accounts.replace("daemon-app\n", ""), "VULNERABLE"),
                                     ("root:invalid\n", "MANUAL")):
                with self.subTest(policy=policy):
                    if policy is not None:
                        approved.write_text(policy)
                    proc = subprocess.run(
                        ["bash", CHECK],
                        env={**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                             "UNIX_RUNALL_MODE": "1", "CIIP_SOLARIS_PASSWD_FILE": str(passwd),
                             "CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS": str(approved) if policy is not None else ""},
                        capture_output=True, text=True, check=True,
                    )
                    result = json.loads(proc.stdout)
                    self.assertEqual(result["final_result"], expected)
                    self.assertIn("일반 로그인 후보 1개", result["command_result"])
                    self.assertIn("last 기록에서 일치 1개", result["command_result"])
                    self.assertNotIn("nobody", result["command_result"])

            last.write_text("#!/bin/sh\nexit 1\n")
            approved.write_text(accounts)
            env = {**os.environ, "PATH": f"{root}{os.pathsep}{os.environ['PATH']}",
                   "UNIX_RUNALL_MODE": "1", "CIIP_SOLARIS_PASSWD_FILE": str(passwd),
                   "CIIP_UNIX_APPROVED_LOCAL_ACCOUNTS": str(approved)}
            result = json.loads(subprocess.check_output(["bash", CHECK], env=env, text=True))
            self.assertEqual(result["final_result"], "GOOD")
            self.assertIn("last 조회 불가", result["command_result"])

            passwd.write_text(passwd.read_text().replace("staff:x:150", "staff:x:invalid"))
            result = json.loads(subprocess.check_output(["bash", CHECK], env=env, text=True))
            self.assertEqual(result["final_result"], "MANUAL")
