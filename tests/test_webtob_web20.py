from contextlib import redirect_stdout
from io import StringIO
import importlib.util
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch


CHECK = Path(__file__).resolve().parents[1] / "lib" / "webtob_tls.py"
sys.path.insert(0, str(CHECK.parent))
import webtob_tls


class WebtoBTlsTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed for the local TLS fixture")
    def test_ipv6_certificate_evidence_through_full_webtob_runner(self):
        runner = CHECK.parents[1] / "03.웹서버/WebtoB/03.웹서버_WebtoB_run_all.sh"
        item_numbers = (*range(4, 13), 14, *range(16, 23), 24, 25, 26)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key, config, arguments = (root / name for name in ("cert.pem", "key.pem", "http.m", "args.json"))
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=ciip-test", "-addext", "subjectAltName=IP:::1",
                 "-keyout", str(key), "-out", str(cert)],
                capture_output=True, check=True, timeout=10,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with socket.socket(socket.AF_INET6) as listener:
                try:
                    listener.bind(("::1", 0))
                except OSError as error:
                    self.skipTest(f"IPv6 loopback is unavailable: {error}")
                listener.listen()
                listener.settimeout(0.2)
                port = str(listener.getsockname()[1])
                config.write_text(
                    f'*NODE n SSLFlag=Y, SSLName=t, Listen="[::1]:{port}"\n'
                    '*SSL t CertificateFile="cert.pem", CertificateKeyFile="key.pem"\n',
                    encoding="utf-8",
                )
                stop = threading.Event()

                def serve():
                    while not stop.is_set():
                        try:
                            connection, _ = listener.accept()
                        except TimeoutError:
                            continue
                        with connection:
                            connection.settimeout(2)
                            try:
                                with context.wrap_socket(connection, server_side=True):
                                    pass
                            except OSError:
                                pass

                platform = root / "03.웹서버/WebtoB"
                shutil.copytree(runner.parent, platform, ignore=shutil.ignore_patterns("results"))
                shutil.copytree(CHECK.parent, root / "lib", ignore=shutil.ignore_patterns("__pycache__"))
                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                try:
                    for hosts, expected in (
                        (["[::1]"], "GOOD"),
                        (["0:0:0:0:0:0:0:1"], "GOOD"),
                        (["::2"], "MANUAL"),
                        (["[::1]", "0:0:0:0:0:0:0:1"], "MANUAL"),
                    ):
                        with self.subTest(hosts=hosts):
                            args = [str(config), "--loopback", "::1", "--ca-file", str(cert)]
                            for host in hosts:
                                args.extend(("--endpoint", host, port))
                            arguments.write_text(json.dumps({"WEB-20": args}), encoding="utf-8")
                            output = subprocess.check_output(
                                ["bash", platform / runner.name],
                                env={**os.environ, "CIIP_WEBTOB_CONFIG": "", "CIIP_RUN_ALL_ARGUMENTS": str(arguments)},
                                text=True, timeout=20,
                            )
                            report = json.loads(Path(output.strip()).read_text(encoding="utf-8"))
                            self.assertEqual(report["error_items"], 0)
                            self.assertEqual(len(report["items"]), 20)
                            self.assertEqual(
                                {item["item_id"]: item["final_result"] for item in report["items"]},
                                {f"WEB-{number:02d}": expected if number == 20 else "MANUAL"
                                 for number in item_numbers},
                            )
                            tls = next(item for item in report["items"] if item["item_id"] == "WEB-20")
                            self.assertIn(f"인증서 검증 연결 {int(expected == 'GOOD')}개", tls["command_result"])
                finally:
                    stop.set()
                    worker.join(timeout=3)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL is needed for the local TLS fixture")
    def test_certificate_is_verified_against_the_requested_host(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key, config = (root / name for name in ("cert.pem", "key.pem", "http.m"))
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                 "-subj", "/CN=site.example", "-addext", "subjectAltName=DNS:site.example",
                 "-keyout", str(key), "-out", str(cert)],
                capture_output=True, check=True, timeout=10,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            with socket.socket() as listener:
                listener.settimeout(5)
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                port = str(listener.getsockname()[1])
                config.write_text(
                    f'*NODE n SSLFlag=Y, SSLName=t, Port="{port}"\n'
                    '*SSL t CertificateFile="cert.pem", CertificateKeyFile="key.pem"\n',
                    encoding="utf-8",
                )

                def serve():
                    for _ in range(2):
                        connection, _ = listener.accept()
                        with connection:
                            try:
                                with context.wrap_socket(connection, server_side=True):
                                    pass
                            except ssl.SSLError:
                                pass

                worker = threading.Thread(target=serve, daemon=True)
                worker.start()
                for host, expected in (("site.example", "GOOD"), ("different.example", "MANUAL")):
                    with self.subTest(host=host):
                        output = subprocess.check_output(
                            [sys.executable, CHECK, config, "--endpoint", host, port, "--ca-file", cert],
                            text=True, timeout=10,
                        )
                        self.assertEqual(output.split()[0], expected)
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())

    def test_equivalent_loopback_endpoints_do_not_count_twice(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "http.m"
            config.write_text(
                "*NODE n SSLFlag=Y, SSLName=t\n"
                "*VHOST h SSLFlag=Y, SSLName=t\n"
                '*SSL t CertificateFile="cert", CertificateKeyFile="key"\n',
            )
            output = StringIO()
            with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                webtob_tls.inspect([config], [("SITE.EXAMPLE", "443"), ("site.example", "0443")],
                                   None, "127.0.0.1")
            self.assertEqual(output.getvalue().split()[0], "MANUAL")
            handshake.assert_not_called()

    def test_configured_tls_hostnames_require_matching_handshakes(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename, configuration in (
                ("http.m", '*NODE n SSLFlag=Y, SSLName=t, Hostname="site.example", '
                 'HostAlias="alias.example"\n*SSL t CertificateFile="cert", CertificateKeyFile="key"'),
                ("config.json", '{"server":{"http":{"http_servers":[{"name":"https",'
                 '"enable_ssl":true,"ssl_name":["t"],"port":[443],"vhosts":[{"name":"site",'
                 '"host_name":["site.example","alias.example"]}]}]}},"ssl":{"ssl_configs":'
                 '[{"name":"t","certificate_file":"cert","certificate_key_file":"key"}]}}'),
            ):
                config = Path(directory) / filename
                config.write_text(configuration)
                for hosts, expected in (
                    (["site.example", "alias.example"], "GOOD"),
                    (["site.example"], "MANUAL"),
                    (["site.example", "unrelated.example"], "MANUAL"),
                ):
                    with self.subTest(filename=filename, hosts=hosts):
                        output = StringIO()
                        with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                            webtob_tls.inspect([config], [(host, "443") for host in hosts], None, "127.0.0.1")
                        self.assertEqual(output.getvalue().split()[0], expected)
                        self.assertEqual(handshake.call_count, len(hosts) if expected == "GOOD" else 0)

    def test_address_specific_tls_precedes_port_and_requires_matching_loopback(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename, content in (
                ("http.m", '*NODE n SSLFlag=Y, SSLName=t, Port="443", Listen="127.0.0.1:8443"\n'
                 '*SSL t CertificateFile="cert", CertificateKeyFile="key"\n'),
                ("config.json", '{"server":{"http":{"http_servers":[{"name":"tls","enable_ssl":true,'
                 '"ssl_name":["t"],"port":[443],"listen_address":["127.0.0.1:8443"]}]}},'
                 '"ssl":{"ssl_configs":[{"name":"t","certificate_file":"cert","certificate_key_file":"key"}]}}'),
            ):
                config = Path(directory) / filename
                config.write_text(content)
                for address, port, expected in (
                    ("127.0.0.1", "8443", "GOOD"),
                    ("127.0.0.1", "443", "MANUAL"),
                    ("127.0.0.2", "8443", "MANUAL"),
                ):
                    with self.subTest(filename=filename, address=address, port=port):
                        output = StringIO()
                        with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                            webtob_tls.inspect([config], [("site.example", port)], None, address)
                        self.assertEqual(output.getvalue().split()[0], expected)
                        self.assertEqual(handshake.call_count, int(expected == "GOOD"))

    def test_open_tls_on_a_different_port_does_not_confirm_the_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "http.m"
            config.write_text(
                '*NODE n SSLFlag=Y, SSLName=t, Port="443"\n'
                '*SSL t CertificateFile="cert", CertificateKeyFile="key"\n',
            )
            output = StringIO()
            with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                webtob_tls.inspect([config], [("site.example", "8443")], None, "127.0.0.1")
            self.assertEqual(output.getvalue().split()[0], "MANUAL")
            handshake.assert_not_called()

    def test_all_ports_of_a_json_tls_listener_require_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.json"
            config.write_text(
                '{"server":{"http":{"http_servers":[{"name":"listener","enable_ssl":true,'
                '"ssl_name":["t"],"port":[443,8443]}]}},"ssl":{"ssl_configs":['
                '{"name":"t","certificate_file":"cert","certificate_key_file":"key"}]}}',
                encoding="utf-8",
            )
            primary = ("site.example", "443")
            secondary = ("site.example", "8443")
            for endpoints, verdict, connections in (
                ([primary], "MANUAL", 0),
                ([primary, secondary], "GOOD", 2),
            ):
                with self.subTest(endpoints=endpoints):
                    output = StringIO()
                    with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                        webtob_tls.inspect([config], endpoints, None, "127.0.0.1")
                    self.assertEqual(output.getvalue().split()[0], verdict)
                    self.assertEqual(handshake.call_count, connections)

    def test_structured_tls_ports_are_an_integer_array(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.json"
            listener = {"name": "listener", "enable_ssl": True, "ssl_name": ["t"]}
            document = {
                "server": {"http": {"http_servers": [listener]}},
                "ssl": {"ssl_configs": [
                    {"name": "t", "certificate_file": "cert", "certificate_key_file": "key"},
                ]},
            }
            for value, expected in (
                (None, "GOOD"), ([443], "GOOD"), (443, "MANUAL"),
                ("443", "MANUAL"), (["443"], "MANUAL"),
            ):
                with self.subTest(port=value):
                    if value is None:
                        listener.pop("port", None)
                    else:
                        listener["port"] = value
                    config.write_text(json.dumps(document), encoding="utf-8")
                    output = StringIO()
                    with patch.object(webtob_tls, "handshake") as handshake, redirect_stdout(output):
                        webtob_tls.inspect([config], [("site.example", "443")], None, "127.0.0.1")
                    self.assertEqual(output.getvalue().split()[0], expected)
                    self.assertEqual(handshake.call_count, int(expected == "GOOD"))

    def test_disabled_tls_requires_valid_listener_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            for filename, listener, expected in (
                ("config.json", {"port": [80]}, "VULNERABLE"),
                ("config.json", {"port": "80"}, "MANUAL"),
                ("config.json", {"listen_address": ["invalid"]}, "MANUAL"),
                ("config.json", {"listen_address": ["127.0.0.1:80", "127.0.0.2:80"]}, "VULNERABLE"),
                ("http.m", 'Port="80"', "VULNERABLE"),
                ("http.m", 'Port="invalid"', "MANUAL"),
                ("http.m", 'Listen="invalid"', "MANUAL"),
                ("http.m", 'Port="invalid", Listen="127.0.0.1:80"', "VULNERABLE"),
            ):
                with self.subTest(filename=filename, listener=listener):
                    config = Path(directory) / filename
                    if filename == "config.json":
                        server = {"name": "http", "enable_ssl": False, **listener}
                        content = json.dumps({"server": {"http": {"http_servers": [server]}}})
                    else:
                        content = f"*NODE n SSLFlag=N, {listener}\n"
                    config.write_text(content, encoding="utf-8")
                    output = StringIO()
                    with redirect_stdout(output):
                        webtob_tls.inspect([config], [], None, "127.0.0.1")
                    self.assertEqual(output.getvalue().split()[0], expected)

    def test_partial_listener_configuration_preserves_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.json"
            plain = {"name": "plain", "port": [8080]}
            tls = {"name": "secure", "enable_ssl": True, "ssl_name": ["cert"]}
            broken = {"name": "broken", "port": "80"}
            duplicate = {"name": "duplicate"}
            for listeners, expected in (
                ([{}, plain], "MANUAL 0 1 0 1"),
                ([plain, broken], "MANUAL 0 1 0 1"),
                ([duplicate, tls, duplicate], "MANUAL 1 0 0 2"),
                ([tls, broken, plain], "MANUAL 1 1 0 1"),
            ):
                with self.subTest(listeners=listeners):
                    document = {
                        "server": {"http": {"http_servers": listeners}},
                        "ssl": {"ssl_configs": [
                            {"name": "cert", "certificate_file": "cert", "certificate_key_file": "key"},
                        ]},
                    }
                    config.write_text(json.dumps(document), encoding="utf-8")
                    output = StringIO()
                    with redirect_stdout(output):
                        webtob_tls.inspect([config], [], None, "127.0.0.1")
                    self.assertEqual(output.getvalue().strip(), expected)

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
    def test_yaml_listener_configuration(self):
        prefix = "server:\n  http:\n    http_servers:\n      - name: listener\n"
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "webtob-config.yaml"
            for flag, expected in (("false", "VULNERABLE"), ("off", "MANUAL"), ("true", "MANUAL")):
                with self.subTest(flag=flag):
                    config.write_text(prefix + f"        enable_ssl: {flag}\n", encoding="utf-8")
                    output = StringIO()
                    with redirect_stdout(output):
                        webtob_tls.inspect([config], [], None, "127.0.0.1")
                    self.assertEqual(output.getvalue().split()[0], expected)

    def test_configured_tls(self):
        for text, expected in (
            ("*NODE\nn\n", "VULNERABLE"),
            ('*NODE\nn SSLFlag=Y, SSLName=t\n*SSL\nt CertificateFile="cert", CertificateKeyFile="key"', "MANUAL"),
            ('*NODE\nn SSLFlag=Y, SSLName=missing\n', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"http1","enable_ssl":false}]}}}', "VULNERABLE"),
            ('{"server":{"http":{"http_servers":[{}]}}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"http1","enable_ssl":false}]}},'
             '"ssl":{"ssl_configs":[{"name":"same"},{"name":"same"}]}}', "MANUAL"),
            ('{"server":{"http":{"http_servers":[{"name":"http1","enable_ssl":true,"ssl_name":["t"]}]}},"ssl":'
             '{"ssl_configs":[{"name":"t","webtob_certificate_file":"cert","webtob_certificate_key_file":"key"}]}}', "MANUAL"),
        ):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "config"
                config.write_text(text)
                output = subprocess.check_output([sys.executable, CHECK, config], text=True)
                self.assertEqual(output.split()[0], expected)
