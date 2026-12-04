import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "webtob_handlers.py"


class WebtoBHandlerTests(unittest.TestCase):
    def test_webtob_six_fastcgi_destinations(self):
        base = {
            "node": {"name": "test"},
            "server": {"http": {"http_servers": [{"name": "main"}]}},
            "service": {},
            "destination": {"htmls": [{"name": "#default_htmls"}]},
        }
        for scope, target, review, expected in (
            (None, None, "", ["GOOD", "1", "0", "0", "0"]),
            ("uri", "php", "", ["MANUAL", "1", "1", "1", "0"]),
            ("ext", "php", "RESTRICTED", ["GOOD", "1", "1", "1", "0"]),
            ("uri", "php", "UNRESTRICTED", ["VULNERABLE", "1", "1", "1", "0"]),
            ("ext", "missing", "RESTRICTED", ["MANUAL", "0", "0", "0", "1"]),
            ("unused", None, "", ["MANUAL", "1", "0", "1", "0"]),
        ):
            with self.subTest(scope=scope, target=target, review=review), tempfile.TemporaryDirectory() as directory:
                config = copy.deepcopy(base)
                if scope:
                    config["destination"]["fcgi"] = {"fcgi_group": [{
                        "name": "php", "fcgi_server": [{"name": "local", "address": "127.0.0.1:9000"}],
                    }]}
                if scope in {"uri", "ext"}:
                    config["service"][scope] = [{
                        "name": "php", "match": {"target": "/app/" if scope == "uri" else "php"},
                        "destination": {"type": "FCGI", "target": target},
                    }]
                config_path = Path(directory) / "webtob-config.json"
                config_path.write_text(json.dumps(config), encoding="utf-8")
                result = subprocess.check_output([sys.executable, CHECK, "CGI", review, config_path], text=True)
                self.assertEqual(result.split(), expected)

    def test_ssi_and_cgi_configurations(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "http.m"
            for handler, content, review, expected in (
                ("SSI", "*NODE\nn\n# *SVRGROUP g SvrType=SSI", "", "GOOD"),
                ("SSI", "*NODE\nn\n*SVRGROUP\ng SvrType=SSI", "", "MANUAL"),
                ("SSI", "*NODE\nn\n*SVRGROUP\ng SvrType=SSI\n*SERVER\ns SvgName=g, MaxProc=2", "", "VULNERABLE"),
                ("CGI", "*NODE\nn\n*URI\nu SvrType=CGI", "", "MANUAL"),
                ("CGI", "*NODE\nn\n*URI\nu SvrType=CGI", "RESTRICTED", "GOOD"),
                ("CGI", "*NODE\nn\n*URI\nu SvrType=CGI", "UNRESTRICTED", "VULNERABLE"),
                ("SSI", '{"node":{}}', "", "MANUAL"),
                ("SSI", '*NODE n Options="ALL"', "", "MANUAL"),
                ("SSI", '*NODE n\n*VHOST h Options="+SSI"', "", "MANUAL"),
                ("SSI", '*NODE n Options="ALL,-SSI"', "", "MANUAL"),
                ("SSI", '*NODE n Options="-SSI"', "", "GOOD"),
                ("SSI", '*NODE n Options="HTML,-SSI"\n*SVRGROUP g SvrType=SSI\n'
                 '*SERVER s SvgName=g, MaxProc=2', "", "GOOD"),
                ("SSI", '*NODE n Options="HTML,-SSI"\n*VHOST h Options="HTML,-SSI"\n'
                 '*SVRGROUP g SvrType=SSI\n*SERVER s SvgName=g, MaxProc=2', "", "GOOD"),
                ("SSI", '*NODE n Options="HTML,-SSI"\n*VHOST h Options="+SSI"\n'
                 '*SVRGROUP g SvrType=SSI\n*SERVER s SvgName=g, MaxProc=2', "", "MANUAL"),
                ("CGI", '*NODE n Options="ALL"', "", "MANUAL"),
                ("CGI", '*NODE n Options="ALL"', "UNRESTRICTED", "VULNERABLE"),
                ("CGI", '*NODE n\n*DIRECTORY d Directory="/app/", ForceMimetype="CGI"', "", "MANUAL"),
                ("SSI", "*NODE n\n*SVRGROUP g SvrType=SSI\ng SvrType=HTML\n*SERVER s SvgName=g, MaxProc=2", "", "MANUAL"),
            ):
                with self.subTest(handler=handler, review=review, expected=expected):
                    config.write_text(content)
                    value = subprocess.check_output([sys.executable, CHECK, handler, review, config], text=True)
                    self.assertEqual(value.split()[0], expected)

    def test_fastcgi_route_must_target_a_configured_listener(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "webtob-config.json"
            valid_match = {"target": "/app/"}
            for targets, match, expected in (
                (["main.app"], valid_match, "GOOD"),
                (["main.missing"], valid_match, "MANUAL"),
                (["main", "missing"], valid_match, "MANUAL"),
                ("main", valid_match, "MANUAL"),
                ([], valid_match, "MANUAL"),
                (["main"], None, "MANUAL"),
                (["main"], {"target": " "}, "MANUAL"),
                (["main"], {"target": "/app/", "type": "unknown"}, "MANUAL"),
                (["main"], {"target": "/app.*", "type": "regex"}, "GOOD"),
            ):
                with self.subTest(targets=targets, match=match):
                    config = {
                        "node": {"name": "test"},
                        "server": {"http": {"http_servers": [
                            {"name": "main", "vhosts": [{"name": "app", "host_name": ["site.example"]}]},
                        ]}},
                        "destination": {"fcgi": {"fcgi_group": [
                            {"name": "php", "fcgi_server": [{"name": "php1", "address": "127.0.0.1:9000"}]},
                        ]}},
                        "service": {"uri": [{
                            "name": "php", "target_http_servers": targets,
                            "destination": {"type": "FCGI", "target": "php"},
                        }]},
                    }
                    if match is not None:
                        config["service"]["uri"][0]["match"] = match
                    path.write_text(json.dumps(config), encoding="utf-8")
                    result = subprocess.check_output([sys.executable, CHECK, "CGI", "RESTRICTED", path], text=True)
                    self.assertEqual(result.split()[0], expected)
