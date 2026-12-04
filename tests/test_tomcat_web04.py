import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Tomcat/WEB04_check.sh"


class TomcatDirectoryListingTests(unittest.TestCase):
    def test_saved_default_servlet_listing_requires_title_and_marker_link(self):
        title = b"<title>Directory Listing For [&#47;list&#47;]</title>"
        marker = b'<a href="/list/marker.txt">marker.txt</a>'
        cases = (
            ("listing", title + marker, "VULNERABLE"),
            ("ordinary page", b"<title>Home</title>" + marker, "MANUAL"),
            ("named context", title + marker.replace(b"/list/", b"/app/list/"), "VULNERABLE"),
            ("different directory", title + marker.replace(b"/list/", b"/elsewhere/"), "MANUAL"),
            ("external authority", title + marker.replace(b"/list/", b"//elsewhere.example/list/"), "MANUAL"),
            ("dot segment", title + marker.replace(b"/list/", b"/tmp/../list/"), "MANUAL"),
            ("different file", title + marker.replace(b"marker.txt", b"other.txt"), "MANUAL"),
        )
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "response.http"
            for name, body, expected in cases:
                with self.subTest(case=name):
                    evidence.write_bytes(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
                    )
                    result = subprocess.check_output(
                        ["bash", SCRIPT, "--listing-response", "marker.txt", evidence],
                        cwd=directory,
                        env={**os.environ, "WS_RUNALL_MODE": "1"},
                        timeout=15,
                    )
                    self.assertEqual(json.loads(result[result.index(b"{"):])["final_result"], expected)
