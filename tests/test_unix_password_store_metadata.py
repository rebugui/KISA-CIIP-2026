import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which("bash") and shutil.which("perl"), "Bash and Perl are required")
class UnixPasswordStoreMetadataTests(unittest.TestCase):
    def test_password_store_metadata_verdicts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "lib").symlink_to(ROOT / "lib", target_is_directory=True)
            commands = root / "commands"
            commands.mkdir()
            for command, content in (
                ("stat", "#!/bin/sh\nexit 1\n"),
                ("perl", '#!/bin/sh\n[ -n "$TEST_METADATA" ] || exit 1\nprintf "%s" "$TEST_METADATA"\n'),
            ):
                stub = commands / command
                stub.write_text(content, encoding="utf-8")
                stub.chmod(0o755)
            fixture = root / "password-store"
            fixture.touch()
            for platform, target in (
                ("AIX", "/etc/security/passwd"),
                ("HP-UX", "/etc/shadow"),
                ("Solaris", "/etc/shadow"),
            ):
                with self.subTest(platform=platform):
                    relative = Path("01.Unix서버") / platform / "U18_check.sh"
                    script = root / relative
                    script.parent.mkdir(parents=True)
                    source = (ROOT / relative).read_text(encoding="utf-8")
                    source = source.replace(f'"{target}"', f'"{fixture}"')
                    source = source.replace('"/tcb/files/auth"', f'"{root / "absent-trusted-store"}"')
                    script.write_text(source, encoding="utf-8")
                    for metadata, verdict in (
                        ("0:0400", "GOOD"),
                        ("0:0600", "VULNERABLE"),
                        ("65534:0400", "VULNERABLE"),
                        ("0:0488", "MANUAL"),
                        ("", "MANUAL"),
                    ):
                        with self.subTest(metadata=metadata):
                            run = subprocess.run(
                                ["bash", str(script)],
                                env=dict(os.environ, PATH=f"{commands}{os.pathsep}{os.environ['PATH']}",
                                         UNIX_RUNALL_MODE="1", TEST_METADATA=metadata),
                                capture_output=True, text=True, timeout=10,
                            )
                            self.assertEqual(run.returncode, 0, run.stderr)
                            record, _ = json.JSONDecoder().raw_decode(run.stdout[run.stdout.index("{"):])
                            self.assertEqual(record["item_id"], "U-18")
                            self.assertEqual(record["final_result"], verdict)
