import gzip
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "web_error_pages.py"


class VendorErrorPageTests(unittest.TestCase):
    def test_nginx_default_bodies_are_not_approved_error_pages(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            response = root / "response"
            builtin = (
                "<html>\n<head><title>500 Internal Server Error</title></head>\n<body>\n"
                "<center><h1>500 Internal Server Error</h1></center>\n"
                "<hr><center>nginx</center>\n</body>\n</html>\n"
            )
            stock = (
                "<h1>An error occurred.</h1>\n"
                "<p>Sorry, the page you are looking for is currently unavailable.<br/>\n"
                "Please try again later.</p>\n"
                "<p><em>Faithfully yours, nginx.</em></p>\n"
            )
            for body, expected in (
                (builtin, "VULNERABLE"),
                (stock, "VULNERABLE"),
                (stock.replace("Faithfully yours, nginx.", "Service support"), "GOOD"),
                ("<p>This service uses nginx.</p>", "GOOD"),
            ):
                with self.subTest(body=body):
                    approved.write_text(body)
                    response.write_text(f"HTTP/1.1 500 Internal Server Error\nServer: nginx\n\n{body}")
                    verdict = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "500", "--case", "500", approved, response],
                        text=True,
                    )
                    self.assertEqual(verdict.split()[0], expected)

    def test_error_responses_match_approved_page(self):
        with tempfile.TemporaryDirectory() as directory:
            scope = Path(directory)
            approved = scope / "approved.html"
            approved.write_text("<h1>Request could not be completed</h1>")
            response = scope / "response"
            for status, body, expected in (
                (404, approved.read_text(), "GOOD"),
                (200, approved.read_text(), "MANUAL"),
                (404, "Custom content", "MANUAL"),
                (404, "<html><center>nginx/1.29.0</center></html>", "VULNERABLE"),
                (404, "java.lang.NullPointerException\n    at jeus.servlet.Test.run(Test.java:11)", "VULNERABLE"),
            ):
                with self.subTest(status=status, expected=expected):
                    response.write_bytes(f"HTTP/1.1 {status} Test\r\nContent-Type: text/html\r\n\r\n{body}".encode())
                    verdict = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(verdict.split()[0], expected)


    def test_response_headers_can_disclose_version_with_an_approved_body(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved.html"
            approved.write_text("<h1>Request unavailable</h1>")
            response = root / "response"
            for header, expected in (
                ("Server: WebtoB", "GOOD"),
                ("Server: WebtoB/6.1.1", "VULNERABLE"),
                ("X-Powered-By: JEUS", "VULNERABLE"),
                ("Malformed header", "MANUAL"),
            ):
                with self.subTest(header=header):
                    response.write_text(f"HTTP/1.1 404 Test\n{header}\n\n{approved.read_text()}")
                    verdict = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(verdict.split()[0], expected)

    def test_missing_required_status_is_counted_as_incomplete(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.write_text("Request unavailable")
            response = root / "response"
            response.write_text("HTTP/1.1 404 Not Found\n\nRequest unavailable")
            result = subprocess.check_output(
                [sys.executable, CHECK, "--case", "404", approved, response], text=True
            )
            self.assertEqual(result.strip(), "MANUAL 2 1 0 1")

    def test_declared_length_must_match_original_response_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.write_text("요청 오류\n", encoding="utf-8")
            body = "요청 오류\r\n".encode()
            response = root / "response"
            for headers, expected in (
                (f"Content-Length: {len(body)}", "GOOD"),
                (f"Content-Length: {len(body) + 2}", "MANUAL"),
                (f"Content-Length: {len(body)}\r\nContent-Length: 1", "MANUAL"),
                ("Transfer-Encoding: chunked", "MANUAL"),
            ):
                with self.subTest(headers=headers):
                    response.write_bytes(f"HTTP/1.1 404 Not Found\r\n{headers}\r\n\r\n".encode() + body)
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(result.split()[0], expected)

    def test_matching_encoded_response_still_reports_header_disclosure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.write_text("Request unavailable")
            response = root / "response"
            compressed = gzip.compress(approved.read_bytes())
            for status, version, expected in (
                (404, "nginx/1.30.8", "VULNERABLE"),
                (404, "nginx", "GOOD"),
                (200, "nginx/1.30.8", "MANUAL"),
            ):
                with self.subTest(status=status, version=version):
                    response.write_bytes(
                        f"HTTP/1.1 {status} Test\r\nServer: {version}\r\n"
                        "Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n".encode()
                        + f"{len(compressed):x}\r\n".encode() + compressed + b"\r\n0\r\n\r\n"
                    )
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(result.split()[0], expected)

    def test_compressed_error_response_requires_complete_unambiguous_framing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.write_text("Request unavailable")
            response = root / "response"
            compressed = gzip.compress(approved.read_bytes())
            chunked = f"{len(compressed):x}\r\n".encode() + compressed + b"\r\n0\r\n\r\n"
            length = f"Content-Length: {len(compressed)}\r\n"
            transfer = "Transfer-Encoding: chunked\r\n"
            for headers, body, expected in (
                (length, compressed, "GOOD"),
                (length, compressed[:-1], "MANUAL"),
                (transfer, chunked[:-2], "MANUAL"),
                (transfer + length, chunked, "MANUAL"),
                (transfer, chunked + b"extra", "MANUAL"),
                ("", compressed + compressed, "MANUAL"),
                ("", gzip.compress(b"x" * (8 * 1024 * 1024 + 1)), "MANUAL"),
                ("", gzip.compress(b"<center>nginx/1.30.8</center>"), "VULNERABLE"),
            ):
                with self.subTest(headers=headers, size=len(body), expected=expected):
                    response.write_bytes(
                        f"HTTP/1.1 404 Not Found\r\nContent-Encoding: gzip\r\n{headers}\r\n".encode() + body
                    )
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(result.split()[0], expected)

    def test_response_prefix_does_not_replace_the_final_response(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved"
            approved.write_text("Request unavailable")
            response = root / "response"
            connect = "HTTP/1.1 200 Connection established\r\nServer: proxy/1.2\r\n\r\n"
            hints = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
            final = "HTTP/1.1 404 Not Found\r\n\r\nRequest unavailable"
            for data, expected in (
                (connect + final, "GOOD"),
                (hints + final, "GOOD"),
                (connect + hints + final, "GOOD"),
                (hints.replace("Link: </style.css>; rel=preload", "Server: nginx/1.2") + final, "VULNERABLE"),
                (connect + hints, "MANUAL"),
                ("HTTP/1.1 101 Switching Protocols\r\n\r\n" + final, "MANUAL"),
                ("HTTP/1.1 200 OK\r\n\r\n" + final, "MANUAL"),
            ):
                with self.subTest(data=data):
                    response.write_bytes(data.encode())
                    result = subprocess.check_output(
                        [sys.executable, CHECK, "--required", "404", "--case", "404", approved, response],
                        text=True,
                    )
                    self.assertEqual(result.split()[0], expected)
