import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB20_check.sh"


class PlainListener(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        request = self.request.recv(4096)
        code = b"200 OK" if request.startswith(b"HEAD ") else b"400 Bad Request"
        self.request.sendall(b"HTTP/1.1 " + code + b"\r\nContent-Length: 0\r\n\r\n")


class ApacheTlsTests(unittest.TestCase):
    def test_plain_ipv6_literal_on_selected_tls_port_is_vulnerable(self):
        class IPv6Listener(socketserver.TCPServer):
            address_family = socket.AF_INET6

        with tempfile.TemporaryDirectory() as directory:
            try:
                listener = IPv6Listener(("::1", 0), PlainListener)
            except OSError as error:
                self.skipTest(f"IPv6 loopback is unavailable: {error}")
            with listener:
                worker = threading.Thread(target=listener.serve_forever, daemon=True)
                worker.start()
                try:
                    result = self.run_check(directory, str(listener.server_address[1]), "[::1]", "::1")
                finally:
                    listener.shutdown()
                    worker.join()
            self.assertEqual(result["final_result"], "VULNERABLE")
            self.assertEqual(result["command_result"], "HTTP 200")

    def test_plain_http_on_selected_tls_port_is_vulnerable(self):
        with tempfile.TemporaryDirectory() as directory:
            with socketserver.TCPServer(("127.0.0.1", 0), PlainListener) as listener:
                port = str(listener.server_address[1])
                worker = threading.Thread(target=listener.serve_forever, daemon=True)
                worker.start()
                try:
                    output = self.run_check(directory, port)
                finally:
                    listener.shutdown()
                    worker.join()
            self.assertEqual(output["final_result"], "VULNERABLE")
            self.assertEqual(output["command_result"], "HTTP 200")
            self.assertEqual(self.run_check(directory, port)["final_result"], "MANUAL")

    def test_plain_check_waits_for_final_response(self):
        for final, expected, evidence in (
            (True, "VULNERABLE", "HTTP 200"),
            (False, "MANUAL", ""),
        ):
            with self.subTest(final=final), tempfile.TemporaryDirectory() as directory:
                class HintsListener(socketserver.BaseRequestHandler):
                    def handle(self):
                        request = self.request.recv(4096)
                        if not request.startswith(b"HEAD "):
                            self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                            return
                        self.request.sendall(b"HTTP/1.1 103 Early Hints\r\n\r\n")
                        if final:
                            self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")

                with socketserver.TCPServer(("127.0.0.1", 0), HintsListener) as listener:
                    worker = threading.Thread(target=listener.serve_forever, daemon=True)
                    worker.start()
                    try:
                        result = self.run_check(directory, str(listener.server_address[1]))
                    finally:
                        listener.shutdown()
                        worker.join()
                self.assertEqual(result["final_result"], expected)
                self.assertEqual(result["command_result"], evidence)

    def run_check(self, directory, port, host="localhost", loopback="127.0.0.1"):
        env = {
            **os.environ,
            "CIIP_HTTPS_HOST": host,
            "CIIP_HTTPS_PORT": port,
            "CIIP_HTTP_LOOPBACK": loopback,
            "WS_RUNALL_MODE": "1",
        }
        output = subprocess.check_output(["bash", SCRIPT], cwd=directory, env=env, timeout=15)
        return json.loads(output)
