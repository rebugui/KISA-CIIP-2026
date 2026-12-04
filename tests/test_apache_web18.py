import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "03.웹서버/Apache/WEB18_check.sh"


class OptionsHandler(http.server.BaseHTTPRequestHandler):
    def do_OPTIONS(self):
        if self.path == "/hints/dav/":
            self.send_response_only(103, "Early Hints")
            self.end_headers()
        self.send_response(200)
        if self.path in {"/dav/", "/hints/dav/"}:
            self.send_header("DAV", "1,2")
        self.end_headers()

    def log_message(self, format, *args):
        pass


class ApacheDavTests(unittest.TestCase):
    def test_options_sends_bracketed_ipv6_host(self):
        class IPv6Handler(OptionsHandler):
            def do_OPTIONS(self):
                if self.headers.get("Host") != f"[::1]:{self.server.server_port}":
                    self.send_error(400)
                    return
                super().do_OPTIONS()

        class IPv6Server(http.server.HTTPServer):
            address_family = socket.AF_INET6

        try:
            listener = IPv6Server(("::1", 0), IPv6Handler)
        except OSError as error:
            self.skipTest(f"IPv6 loopback is unavailable: {error}")
        with listener:
            worker = threading.Thread(target=listener.serve_forever, daemon=True)
            worker.start()
            try:
                probe = SCRIPT.parents[2] / "lib/http_dav_check.py"
                for host, path, expected in (
                    ("::1", "/dav/", "DAV"),
                    ("[::1]", "/dav/", "DAV"),
                    ("[::1]", "/", ""),
                ):
                    with self.subTest(host=host, path=path):
                        output = subprocess.check_output(
                            [sys.executable, probe, host, str(listener.server_port), path, "::1"],
                            text=True, timeout=10,
                        )
                        self.assertEqual(output.strip(), expected)
            finally:
                listener.shutdown()
                worker.join()

    def test_loaded_module_and_dav_endpoint_require_runtime_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            apachectl = Path(directory) / "apache2ctl"
            apachectl.write_text(
                "#!/bin/sh\nprintf '%s\\n' 'Loaded Modules:' "
                "' core_module (static)' \"$FIXTURE_MODULE\"\n",
                encoding="utf-8",
            )
            apachectl.chmod(0o755)
            with http.server.HTTPServer(("127.0.0.1", 0), OptionsHandler) as listener:
                worker = threading.Thread(target=listener.serve_forever, daemon=True)
                worker.start()
                try:
                    cases = (
                        ("dav", "/dav/", "VULNERABLE"),
                        ("dav", "/", "MANUAL"),
                        ("proxy", "", "MANUAL"),
                        ("proxy", "/", "MANUAL"),
                        ("proxy", "/dav/", "VULNERABLE"),
                        ("proxy", "/hints/dav/", "VULNERABLE"),
                        ("alias", "", "GOOD"),
                    )
                    for module, path, expected in cases:
                        with self.subTest(module=module, path=path):
                            env = {
                                **os.environ,
                                "PATH": f"{directory}{os.pathsep}{os.environ['PATH']}",
                                "CIIP_APACHE_CONFIG": "",
                                "FIXTURE_MODULE": f" {module}_module (shared)",
                                "CIIP_APACHE_DAV_HOST": "localhost",
                                "CIIP_APACHE_DAV_PATH": path,
                                "CIIP_APACHE_DAV_PORT": str(listener.server_port),
                                "CIIP_HTTP_LOOPBACK": "127.0.0.1",
                                "WS_RUNALL_MODE": "1",
                            }
                            output = subprocess.check_output(
                                ["bash", SCRIPT], cwd=directory, env=env, timeout=15,
                            )
                            self.assertEqual(json.loads(output)["final_result"], expected)
                finally:
                    listener.shutdown()
                    worker.join()
