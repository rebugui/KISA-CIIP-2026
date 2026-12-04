import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB04_check.sh"


class ApacheDirectoryIndexTests(unittest.TestCase):
    def test_prefers_httpd_over_a_service_only_apachectl(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("awk", "cat", "dirname", "date", "grep", "hostname"):
                (root / name).symlink_to(shutil.which(name))
            wrapper = root / "apachectl"
            wrapper.write_text("#!/bin/sh\nexit 2\n", encoding="utf-8")
            wrapper.chmod(0o755)
            server = root / "httpd"
            server.write_text(
                '#!/bin/sh\n[ "$1" = -M ] || exit 2\n'
                "printf '%s\\n' 'Loaded Modules:' ' core_module (static)'\n",
                encoding="utf-8",
            )
            server.chmod(0o755)
            output = subprocess.check_output(
                [shutil.which("bash"), SCRIPT],
                env={**os.environ, "PATH": directory, "CIIP_APACHE_CONFIG": "", "WS_RUNALL_MODE": "1"},
                text=True, timeout=15,
            )
            self.assertEqual(json.loads(output)["final_result"], "GOOD")

    def test_only_complete_directory_listing_confirms_exposure(self):
        listing = b'<title>Index of /test</title><a href="marker.txt">marker.txt</a>'
        other_page = b'<title>Home</title><a href="marker.txt">marker.txt</a>'
        cases = (
            ("listing", 200, listing, len(listing), "VULNERABLE"),
            ("ordinary link", 200, other_page, len(other_page), "MANUAL"),
            ("different directory", 200, listing.replace(b'href="marker.txt"', b'href="/other/marker.txt"'),
             len(listing) + len(b"/other/"), "MANUAL"),
            ("truncated", 200, listing, len(listing) + 1, "MANUAL"),
            ("denied", 403, b"Forbidden", 9, "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "response.http"
            for label, status, body, length, expected in cases:
                with self.subTest(case=label):
                    evidence.write_bytes(
                        f"HTTP/1.1 {status}\r\nContent-Length: {length}\r\n\r\n".encode()
                        + body
                    )
                    output = subprocess.check_output(
                        ["bash", SCRIPT, "marker.txt", evidence],
                        cwd=directory,
                        env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_APACHE_CONFIG": "/"},
                        timeout=15,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)

    def test_proxy_module_requires_response_evidence_even_without_autoindex(self):
        with tempfile.TemporaryDirectory() as directory:
            command = Path(directory) / "apache2ctl"
            command.write_text(
                "#!/bin/sh\nprintf '%s\\n' 'Loaded Modules:' ' core_module (static)' "
                "\"$FIXTURE_MODULE\"\n"
            )
            command.chmod(0o755)
            for module, expected in (
                (" alias_module (shared)", "GOOD"),
                (" proxy_module (shared)", "MANUAL"),
            ):
                with self.subTest(module=module):
                    output = subprocess.check_output(
                        ["bash", SCRIPT],
                        cwd=directory,
                        env={**os.environ, "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                             "CIIP_APACHE_CONFIG": "", "WS_RUNALL_MODE": "1", "FIXTURE_MODULE": module},
                        timeout=15,
                    )
                    self.assertEqual(json.loads(output)["final_result"], expected)
