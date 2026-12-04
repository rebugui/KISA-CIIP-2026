import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class SolarisHomeScopeTests(unittest.TestCase):
    def test_reserved_identities_do_not_count_as_login_homes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / "lib", root / "lib")
            home = root / "home"
            home.mkdir(mode=0o700)
            passwd = root / "passwd"
            regular = f"staff:x:{os.geteuid()}:0::{home}:/bin/sh\n"
            passwd.write_text(
                regular + "nobody:x:60001:60001::/:\n"
                f"noaccess:x:60002:60002::{root / 'unused'}:" + "\n"
                "nobody4:x:65534:65534::/:\n"
            )
            for item in (31, 32, 33):
                with self.subTest(item=item):
                    relative = Path("01.Unix서버/Solaris") / f"U{item:02}_check.sh"
                    target = root / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text((ROOT / relative).read_text().replace("/etc/passwd", str(passwd)))
                    proc = subprocess.run(
                        ["bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                        check=True, capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(json.loads(proc.stdout)["final_result"], "GOOD")

            passwd.write_text(regular + "custom:x:60001:60001::/:/bin/sh\n")
            target = root / "01.Unix서버/Solaris/U31_check.sh"
            proc = subprocess.run(
                ["bash", target], env={**os.environ, "UNIX_RUNALL_MODE": "1"},
                check=True, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(json.loads(proc.stdout)["final_result"], "VULNERABLE")
