import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB17_check.sh"


class ApacheAliasTests(unittest.TestCase):
    def test_included_alias_needs_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            main = directory / "httpd.conf"
            included = directory / "included settings.conf"
            main.write_text("# Alias /ignored /tmp\n", encoding="utf-8")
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
                ("# Alias /ignored /tmp\n", "GOOD"),
                ('aLiAs "/assets/" "/tmp/assets/"\n', "MANUAL"),
                ('ScriptAliasMatch "^/app/" "/tmp/cgi/"\n', "MANUAL"),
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
