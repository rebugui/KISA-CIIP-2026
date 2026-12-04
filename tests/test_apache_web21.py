from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/Apache/WEB21_check.sh")


class RedirectHandler(BaseHTTPRequestHandler):
    routes = {
        "/valid": (308, "https://example.test/valid"),
        "/http": (301, "http://example.test/http"),
        "/other": (302, "https://other.test/other"),
        "/plain": (200, None),
        "/unavailable": (503, None),
    }

    def do_GET(self):
        code, target = self.routes[self.path]
        self.send_response(code)
        if target:
            self.send_header("Location", target)
        self.end_headers()

    def log_message(self, *_):
        pass


class ApacheRedirectTests(unittest.TestCase):
    def test_http_responses_for_selected_virtual_host(self):
        with HTTPServer(("127.0.0.1", 0), RedirectHandler) as server, tempfile.TemporaryDirectory() as tmp:
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                root = Path(tmp)
                shutil.copytree(ROOT / "lib", root / "lib")
                for platform in ("Apache", "Nginx", "WebtoB"):
                    relative = Path("03.웹서버") / platform / SCRIPT.name
                    script = root / relative
                    script.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(ROOT / relative, script)
                    self.assert_redirects(script, server)
            finally:
                server.shutdown()
                thread.join()

    def assert_redirects(self, script, server):
        for path, verdict in (
            ("/valid", "GOOD"), ("/plain", "VULNERABLE"),
            ("/http", "VULNERABLE"), ("/other", "VULNERABLE"),
            ("/unavailable", "MANUAL"),
        ):
            with self.subTest(path=path):
                output = subprocess.run(
                    ["bash", str(script)], check=True, capture_output=True, text=True, timeout=10,
                    env={**os.environ, "WS_RUNALL_MODE": "1", "CIIP_HTTP_HOST": "example.test",
                         "CIIP_HTTP_PORT": str(server.server_port), "CIIP_HTTP_PATH": path},
                ).stdout
                record = json.loads(output)
                self.assertEqual(record["item_id"], "WEB-21")
                self.assertEqual(record["final_result"], verdict)
                self.assertNotIn("example.test", output)
