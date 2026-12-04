from pathlib import Path
import socket
import subprocess
import sys
import threading
import unittest


CHECK = Path(__file__).resolve().parents[1] / "lib" / "http_redirect_check.py"


class HttpRedirectTests(unittest.TestCase):
    def test_ipv6_redirect_origin(self):
        for location, expected in (
            ("https://[0:0:0:0:0:0:0:1]:8443/", "GOOD 308"),
            ("https://[::2]:8443/", "VULNERABLE 308"),
            ("https://[::1]/", "VULNERABLE 308"),
            ("https://user@[::1]:8443/", "VULNERABLE 308"),
            ("https://[::1]extra:8443/", "MANUAL 308"),
        ):
            with self.subTest(location=location), socket.socket(socket.AF_INET6) as listener:
                try:
                    listener.bind(("::1", 0))
                except OSError as error:
                    self.skipTest(f"IPv6 loopback is unavailable: {error}")
                listener.listen()
                port = str(listener.getsockname()[1])
                requests = []

                def serve():
                    listener.settimeout(2)
                    try:
                        connection, _ = listener.accept()
                    except TimeoutError:
                        return
                    with connection, connection.makefile("rb") as request:
                        while (line := request.readline()) not in (b"\r\n", b""):
                            requests.append(line)
                        connection.sendall(
                            f"HTTP/1.1 308 Redirect\r\nLocation: {location}\r\n\r\n".encode("ascii")
                        )

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                output = subprocess.check_output(
                    [sys.executable, CHECK, "::1", port, "/", "[::1]", "8443", "::1"],
                    text=True, timeout=10,
                )
                thread.join(timeout=3)
                self.assertEqual(output.strip(), expected)
                self.assertIn(f"Host: [::1]:{port}\r\n".encode("ascii"), requests)

    def test_uses_final_response_after_early_hints(self):
        hint = b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n"
        for prefix, response, expected in (
            (hint, b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://site.example/\r\n\r\n", "GOOD 308"),
            (hint * 2, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "VULNERABLE 200"),
            (hint, b"", "MANUAL 0"),
            (hint * 17, b"HTTP/1.1 200 OK\r\n\r\n", "MANUAL 0"),
        ):
            with self.subTest(expected=expected), socket.socket() as listener:
                listener.settimeout(5)
                listener.bind(("127.0.0.1", 0))
                listener.listen()

                def serve():
                    connection, _ = listener.accept()
                    with connection, connection.makefile("rb") as request:
                        while request.readline() not in (b"\r\n", b""):
                            pass
                        connection.sendall(prefix + response)

                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                port = str(listener.getsockname()[1])
                output = subprocess.check_output(
                    [sys.executable, CHECK, "site.example", port, "/", "site.example", "443", "127.0.0.1"],
                    text=True, timeout=10,
                )
                thread.join(timeout=5)
                self.assertEqual(output.strip(), expected)
