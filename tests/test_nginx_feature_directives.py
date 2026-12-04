import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "03.웹서버/Nginx/WEB04_check.sh"


class NginxAutoindexTests(unittest.TestCase):
    def test_dump_covers_includes_comments_and_inline_directives(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            nginx = root / "nginx"
            nginx.write_text('#!/bin/sh\n[ "$1" = -T ] && cat "$DUMP"\n')
            nginx.chmod(0o755)
            dump = root / "dump"
            for config, expected in (
                ('http { server { autoindex off; } }', "GOOD"),
                ('http { server { location / { autoindex off; proxy_pass http://127.0.0.1:8090; } } }', "MANUAL"),
                ('http { server { location / { autoindex on; proxy_pass http://127.0.0.1:8090; } } }', "VULNERABLE"),
                ('http { server { add_header X-Test "; autoindex on;"; } }', "GOOD"),
                ('http { include /tmp/site; }\n# configuration file /tmp/site:\n'
                 'server { location / { autoindex\n on; } }', "VULNERABLE"),
                ('http { server { # autoindex on;\n autoindex "off"; } }', "GOOD"),
                (None, "MANUAL"),
            ):
                with self.subTest(config=config):
                    if config is not None:
                        dump.write_text("# configuration file /etc/nginx/nginx.conf:\n" + config)
                    else:
                        dump.unlink(missing_ok=True)
                    proc = subprocess.run(
                        ["bash", str(SCRIPT)],
                        env={**os.environ, "WS_RUNALL_MODE": "1", "DUMP": str(dump),
                             "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    row = json.loads(proc.stdout[proc.stdout.index("{"):])
                    self.assertEqual(row["final_result"], expected)

    def test_features_use_validated_includes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            nginx = root / "nginx"
            nginx.write_text('#!/bin/sh\n[ "$1" = -T ] && cat "$DUMP"\n')
            nginx.chmod(0o755)
            dump = root / "dump"
            for number, directive, expected in (
                (5, 'add_header X-Test "fastcgi_pass fixture";', "GOOD"),
                (5, "fastcgi_pass\n 127.0.0.1:8090;", "MANUAL"),
                (5, "uwsgi_pass 127.0.0.1:8090;", "MANUAL"),
                (5, None, "MANUAL"),
                (6, "try_files $uri =404;", "MANUAL"),
                (6, 'auth_basic "Restricted"; auth_basic_user_file /tmp/fixture;', "MANUAL"),
                (8, "client_max_body_size\n 0;", "MANUAL"),
                (10, 'add_header X-Test "proxy_pass http://example.invalid";', "GOOD"),
                (10, "proxy_pass\n http://127.0.0.1:8089;", "MANUAL"),
                (10, None, "MANUAL"),
                (12, "disable_symlinks off;", "VULNERABLE"),
                (12, "disable_symlinks if_not_owner;", "VULNERABLE"),
                (12, "disable_symlinks on from=$document_root;", "MANUAL"),
                (12, "disable_symlinks on;", "MANUAL"),
                (12, "root /tmp/public;", "VULNERABLE"),
                (12, None, "MANUAL"),
                (17, "root /tmp/public;", "GOOD"),
                (17, "alias\n /tmp/static/;", "MANUAL"),
                (17, None, "MANUAL"),
                (20, "listen 443; ssl_certificate /tmp/site.pem;", "VULNERABLE"),
                (20, "listen\n 8443 ssl; ssl_certificate /tmp/site.pem;", "GOOD"),
                (20, "listen 443 ssl; ssl_reject_handshake on;", "MANUAL"),
                (20, None, "MANUAL"),
                (18, "dav_methods off;", "GOOD"),
                (18, "dav_methods off; proxy_pass http://127.0.0.1:8089;", "MANUAL"),
                (18, "dav_methods off; grpc_pass grpc://127.0.0.1:8089;", "MANUAL"),
                (18, "dav_methods PUT; proxy_pass http://127.0.0.1:8089;", "VULNERABLE"),
                (18, "dav_methods\n PUT MKCOL;", "VULNERABLE"),
                (18, "dav_methods put mkcol;", "VULNERABLE"),
                (18, None, "MANUAL"),
                (19, "ssi off;", "GOOD"),
                (19, "ssi off; proxy_pass http://127.0.0.1:8090;", "MANUAL"),
                (19, "ssi off; fastcgi_pass 127.0.0.1:8090;", "MANUAL"),
                (19, "ssi on; proxy_pass http://127.0.0.1:8090;", "VULNERABLE"),
                (19, "ssi\n on;", "VULNERABLE"),
                (19, "ssi ON;", "VULNERABLE"),
                (19, None, "MANUAL"),
            ):
                with self.subTest(number=number, directive=directive):
                    if directive is None:
                        dump.unlink(missing_ok=True)
                    else:
                        server_body = directive if number == 20 else f"location / {{ {directive} }}"
                        dump.write_text("# configuration file /etc/nginx/nginx.conf:\n"
                                        "http { include /tmp/site; }\n"
                                        "# configuration file /tmp/site:\n"
                                        f"server {{ {server_body} }}\n")
                    proc = subprocess.run(
                        ["bash", str(SCRIPT.with_name(f"WEB{number:02}_check.sh"))],
                        env={**os.environ, "WS_RUNALL_MODE": "1", "DUMP": str(dump),
                             "CIIP_NGINX_CONFIG": "",
                             "PATH": f"{root}{os.pathsep}{os.environ['PATH']}"},
                        capture_output=True, text=True, check=True, timeout=10,
                    )
                    row = json.loads(proc.stdout[proc.stdout.index("{"):])
                    self.assertEqual(row["final_result"], expected)
                    if number == 6 and directive and directive.startswith("auth_basic "):
                        self.assertIn("인증 설정 1건", row["command_result"])
                    if number == 8:
                        self.assertIn("미제한 1건", row["command_result"])
