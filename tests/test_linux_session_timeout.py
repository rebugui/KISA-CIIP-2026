import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux startup-file checks")
class LinuxSessionTimeoutTests(unittest.TestCase):
    def test_startup_file_execution_and_timeout_verdict(self):
        cases = (
            ("# Session timeout\n\nTMOUT=600\n", "600", "GOOD"),
            ("TMOUT=600\nexport TMOUT\n", "600", "GOOD"),
            ("TMOUT=601 # seconds\nexport TMOUT # child shells\n", "601", "VULNERABLE"),
            ("TMOUT=600#seconds\nexport TMOUT\n", "600#seconds", "MANUAL"),
            ("TMOUT=600#seconds\n", "600#seconds", "MANUAL"),
            ("export TMOUT=600 # seconds\n", "600", "GOOD"),
            ("export TMOUT\n", "unset", "MANUAL"),
            ("TMOUT=601\n", "601", "VULNERABLE"),
            ("if false; then\n    TMOUT=600\nfi\n", "unset", "MANUAL"),
            ("if true; then\n    TMOUT=600\nfi\n", "600", "MANUAL"),
            ("cat >/dev/null <<'EOF'\nTMOUT=600\nEOF\n", "unset", "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            profile = root / "profile"
            (root / "platform" / "checks").mkdir(parents=True)
            (root / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            script = root / "platform" / "checks" / "U12_check.sh"
            original_paths = "/etc/profile /etc/bash.bashrc /etc/bashrc /etc/profile.d/*.sh"
            for platform in ("Debian", "RedHat"):
                source = (ROOT / "01.Unix서버" / platform / script.name).read_text()
                self.assertIn(f"for file in {original_paths}; do", source)
                script.write_text(source.replace(
                    f"for file in {original_paths}; do",
                    'for file in "$CIIP_TEST_PROFILE"; do',
                ))
                for content, timeout, verdict in cases:
                    with self.subTest(platform=platform, content=content):
                        profile.write_text(content)
                        login = subprocess.run(
                            ["bash", "--noprofile", "-lc",
                             'unset TMOUT; source "$1"; printf "%s" "${TMOUT-unset}"',
                             "bash", str(profile)],
                            check=True, capture_output=True, text=True, timeout=10,
                        )
                        self.assertEqual(login.stdout, timeout)
                        result = subprocess.run(
                            ["bash", str(script)], cwd=root,
                            env={**os.environ, "UNIX_RUNALL_MODE": "1",
                                 "CIIP_TEST_PROFILE": str(profile)},
                            capture_output=True, text=True, timeout=10,
                        )
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(json.loads(result.stdout)["final_result"], verdict)
