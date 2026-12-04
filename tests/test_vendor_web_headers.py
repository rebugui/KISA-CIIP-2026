import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_response_headers.py"


class VendorWebHeaderTests(unittest.TestCase):
    def test_version_and_platform_disclosure(self):
        cases = (
            ("HTTP/1.1 200 OK\r\nServer: WebtoB/6.1\r\n\r\n", "VULNERABLE"),
            ("HTTP/1.1 404 Not Found\r\nX-Powered-By: JEUS/9\r\n\r\n", "VULNERABLE"),
            ("HTTP/2 200\r\nServer: WebtoB (Linux)\r\n\r\n", "VULNERABLE"),
            ("HTTP/2 200\r\nServer: WebtoB\r\n\r\n", "MANUAL"),
            ("HTTP/2 200\r\nServer: WebtoB\r\n\r\nHTTP/2 404\r\nServer: gateway\r\n\r\n", "GOOD"),
            ("HTTP/2 200\r\nServer: gateway\r\n\r\nHTTP/2 404\r\nX-Powered-By: unknown\r\n\r\n", "MANUAL"),
            ("HTTP/1.1 200 OK\r\nX-AspNetMvc-Version: 5.2\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n", "VULNERABLE"),
            ("HTTP/2 200\r\nServer: WebtoB/6.1", "MANUAL"),
            ("HTTP/3 200\r\nServer: WebtoB/6.1\r\n\r\nHTTP/3 404\r\nServer:", "VULNERABLE"),
            ("HTTP/3 200\r\nServer: WebtoB\r\n\r\nHTTP/3 404\r\nServer:", "MANUAL"),
            ("HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 404\r\nServer: nginx\r\n\r\n", "MANUAL"),
            ("HTTP/1.1 200 Connection established\r\nServer: proxy/1.2\r\n\r\n"
             "HTTP/2 200\r\nServer: nginx\r\n\r\nHTTP/2 404\r\nServer: nginx\r\n\r\n", "GOOD"),
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "headers"
            for snapshot, expected in cases:
                with self.subTest(expected=expected, snapshot=snapshot):
                    path.write_bytes(snapshot.encode("ascii"))
                    result = subprocess.check_output([sys.executable, CHECK, path], text=True)
                    self.assertEqual(result.split()[0], expected)
                    self.assertNotIn("WebtoB", result)

    def test_normal_and_error_responses_must_be_paired_per_snapshot(self):
        success = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"
        error = b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\n\r\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first_host = root / "first-host.headers"
            second_host = root / "second-host.headers"
            first_host.write_bytes(success)
            second_host.write_bytes(error)
            command = [sys.executable, CHECK, first_host, second_host]
            split = subprocess.check_output(command, text=True, timeout=10)
            self.assertEqual(split.split(), ["MANUAL", "2", "0", "2"])

            first_host.write_bytes(success + error)
            second_host.write_bytes(success + error)
            paired = subprocess.check_output(command, text=True, timeout=10)
            self.assertEqual(paired.split(), ["GOOD", "2", "0", "0"])
