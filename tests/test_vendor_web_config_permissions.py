import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class VendorWebConfigPermissionsTests(unittest.TestCase):
    def test_web14_protected_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for product, filename in (
                ("Apache", "httpd.conf"), ("JEUS", "accounts.xml"),
                ("WebtoB", "http.m"), ("Nginx", "nginx.conf"), ("Tomcat", "server.xml"),
            ):
                config = root / filename
                config.touch()
                script = ROOT / "03.웹서버" / product / "WEB14_check.sh"
                env = {**os.environ, "WS_RUNALL_MODE": "1",
                       f"CIIP_{product.upper()}_SERVICE_UID": str(os.getuid()),
                       f"CIIP_{product.upper()}_SERVICE_GID": str(os.getgid())}
                for mode, expected in ((0o640, "GOOD"), (0o644, "VULNERABLE"), (0o660, "MANUAL")):
                    with self.subTest(product=product, mode=mode):
                        config.chmod(mode)
                        output = subprocess.check_output(["bash", script, config], env=env, text=True)
                        self.assertEqual(json.loads(output)["final_result"], expected)
                link = root / f"{product}.link"
                link.symlink_to(config)
                output = subprocess.check_output(["bash", script, link], env=env, text=True)
                self.assertEqual(json.loads(output)["final_result"], "MANUAL")
