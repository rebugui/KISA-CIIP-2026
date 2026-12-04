import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class WebDefaultContentTests(unittest.TestCase):
    def test_known_installation_paths_and_incomplete_evidence(self):
        for platform, variable, binary, installation_file, manual_path, sample_path in (
            ("JEUS", "JEUS_HOME", "jeusadmin", "lib/system/bootstrap.jar", "docs/manuals/default/web-manager", "samples"),
            ("WebtoB", "WEBTOBDIR", "wscfl", "bin/wsboot", "docs/manuals", "samples"),
            ("WebtoB", "WEBTOB6_HOME_PATH", "wsadmin", "bin/wsboot", "docs/manuals", "samples"),
            ("WebtoB", "WEBTOB_HOME", "webtob", "bin/wsboot", "docs/manuals", "samples"),
            ("Tomcat", "CATALINA_HOME", "catalina.sh", "", "webapps/docs", "webapps/examples"),
        ):
            scenarios = (
                ("missing-installation", "MANUAL"), ("absent", "GOOD"),
                ("sample", "VULNERABLE"), ("manual", "VULNERABLE"),
                ("link", "MANUAL"), ("empty", "MANUAL"),
            )
            if installation_file:
                scenarios += (("tool-only", "MANUAL"),)
            for scenario, expected in scenarios:
                with self.subTest(platform=platform, scenario=scenario), tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    relative = Path("03.웹서버") / platform / "WEB07_check.sh"
                    script = root / relative
                    script.parent.mkdir(parents=True)
                    shutil.copy2(ROOT / relative, script)
                    shutil.copytree(ROOT / "lib", root / "lib")
                    home = root / "install dir"
                    (home / "bin").mkdir(parents=True)
                    if platform == "Tomcat":
                        (home / "webapps").mkdir()
                        (home / "conf").mkdir()
                        (home / "conf/server.xml").write_text(
                            '<Server><Service><Engine name="Catalina">'
                            '<Host name="localhost" appBase="webapps"/>'
                            '</Engine></Service></Server>',
                            encoding="utf-8",
                        )
                    if scenario != "missing-installation":
                        marker = home / "bin" / binary
                        marker.write_text('#!/bin/sh\nexit 99\n')
                        marker.chmod(0o755)
                    if installation_file and scenario not in {"missing-installation", "tool-only"}:
                        artifact = home / installation_file
                        artifact.parent.mkdir(parents=True, exist_ok=True)
                        artifact.write_text("installation fixture", encoding="utf-8")
                    if scenario in {"manual", "sample"}:
                        directory = home / (manual_path if scenario == "manual" else sample_path)
                        directory.mkdir(parents=True)
                        (directory / ".example").write_text("fixture-only-secret")
                    if scenario == "link":
                        (home / sample_path).symlink_to(root)
                    if scenario == "empty":
                        (home / sample_path).mkdir()
                    env = {
                        key: value for key, value in os.environ.items()
                        if key not in {"WEBTOBDIR", "WEBTOB6_HOME_PATH", "WEBTOB_HOME"}
                    }
                    env.update({variable: str(home), "WS_RUNALL_MODE": "1"})
                    if platform == "Tomcat":
                        env.update(CATALINA_BASE=str(home), CIIP_TOMCAT_WEBAPPS_DIR="")
                    result = subprocess.run(
                        ["bash", str(script)],
                        env=env,
                        check=True, capture_output=True, text=True, timeout=10,
                    )
                    record = json.loads(result.stdout)
                    self.assertEqual(record["item_id"], "WEB-07")
                    self.assertEqual(record["final_result"], expected)
                    self.assertNotIn("fixture-only-secret", result.stdout)
