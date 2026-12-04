import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB10_check.sh"


class ApacheProxyTests(unittest.TestCase):
    def test_included_proxy_needs_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            main = directory / "httpd.conf"
            included = directory / "included settings.conf"
            main.write_text("# ProxyPass /ignored http://localhost/\n", encoding="utf-8")
            mock = directory / "apache2ctl"
            mock.write_text(
                '#!/bin/sh\nprintf "Included configuration files:\\n  (*) %s\\n    (1) %s\\n" '
                '"$CIIP_APACHE_CONFIG" "$FIXTURE_INCLUDE"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            env = {
                **os.environ,
                "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                "WS_RUNALL_MODE": "1",
                "CIIP_APACHE_CONFIG": str(main),
                "FIXTURE_INCLUDE": str(included),
            }
            for content, expected in (
                ("# ProxyPass /ignored http://localhost/\n", "GOOD"),
                ('pRoXyPaSs "/app/" "http://localhost/"\n', "MANUAL"),
                ('RewriteRule "^/app/" "http://localhost/" [P,L]\n', "MANUAL"),
                (None, "MANUAL"),
            ):
                with self.subTest(content=content):
                    if content is None:
                        included.unlink()
                    else:
                        included.write_text(content, encoding="utf-8")
                    output = subprocess.check_output(["bash", SCRIPT], env=env, timeout=15)
                    result = json.loads(output)
                    self.assertEqual(result["final_result"], expected)
