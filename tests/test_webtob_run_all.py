import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
WEBTOB = Path("03.웹서버/WebtoB")
RUNNER = "03.웹서버_WebtoB_run_all.sh"


@unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML is required for YAML checks")
class WebtoBYamlBatchTests(unittest.TestCase):
    def test_yaml_configuration_across_checks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            checks = root / WEBTOB
            shutil.copytree(ROOT / WEBTOB, checks, ignore=shutil.ignore_patterns("results"))
            shutil.copytree(ROOT / "lib", root / "lib")
            service = root / "service"
            service.mkdir()
            (root / "bin").mkdir()
            admin = root / "bin" / "wsadmin"
            admin.write_text('#!/bin/sh\n[ "$1" = "--version" ] || exit 1\necho "WebtoB 6.0 Fix #0"\n',
                             encoding="utf-8")
            admin.chmod(0o755)
            (root / "bin" / "wsboot").write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            (root / "samples").mkdir()
            (root / "samples/example.txt").touch()
            config = root / "webtob-config.yaml"
            config.write_text(
                """node: {name: main, limit_request_body_size: 512}
server:
  http:
    common_config: {doc_root: service, enable_directory_index: false, alias: [images]}
    http_servers: [{name: main, enable_ssl: false}]
alias:
  alias_list: [{name: images, url: /images/, real_path: /srv/images/}]
destination:
  reverse_proxy:
    reverse_proxy_group:
      - name: backend
        reverse_proxy_server: [{name: upstream, address: '127.0.0.1:8080'}]
service:
  uri:
    - name: example
      match: {target: /service/}
      destination: {type: REVERSE_PROXY, target: backend}
""",
                encoding="utf-8",
            )
            proxy, aliases = root / "proxy", root / "aliases"
            proxy.write_text("example|/service/|127.0.0.1:8080\n", encoding="utf-8")
            aliases.write_text("images\t/images/\t/srv/images/\n", encoding="utf-8")
            arguments = root / "arguments.json"
            settings = {f"WEB-{item:02d}": [str(config)] for item in (4, 6, 8, 10, 12, 17, 18, 20)}
            settings["WEB-11"] = ["--install-root", str(root), "--approved-root", str(service), str(config)]
            arguments.write_text(json.dumps(settings), encoding="utf-8")
            installation_keys = {"WEBTOB_HOME", "WEBTOB6_HOME_PATH", "WEBTOBDIR"}
            environment = {
                key: value for key, value in os.environ.items()
                if not key.startswith("CIIP_") and key not in installation_keys
            }
            environment.update({
                "PATH": f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                "WEBTOB6_HOME_PATH": str(root),
                "CIIP_RUN_ALL_ARGUMENTS": str(arguments),
                "CIIP_WEBTOB_DOWNLOAD_LIMIT": "DISABLED",
                "CIIP_WEBTOB_APPROVED_PROXY_ROUTES": str(proxy),
                "CIIP_WEBTOB_APPROVED_ALIASES": str(aliases),
            })
            expected = dict.fromkeys((
                "WEB-04", "WEB-05", "WEB-06", "WEB-07", "WEB-08", "WEB-09", "WEB-10",
                "WEB-11", "WEB-12", "WEB-14", "WEB-16", "WEB-17", "WEB-18", "WEB-19",
                "WEB-20", "WEB-21", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
            ), "MANUAL")
            expected.update(dict.fromkeys(("WEB-04", "WEB-08", "WEB-10", "WEB-11", "WEB-17", "WEB-18"), "GOOD"))
            expected.update(dict.fromkeys(("WEB-07", "WEB-12", "WEB-20"), "VULNERABLE"))
            for conflicting, malformed, version in (
                (False, False, "6.0 Fix #0"),
                (True, False, ""),
                (False, True, "6.0 Fix #0"),
            ):
                with self.subTest(conflicting=conflicting, malformed=malformed):
                    scenario_expected = expected.copy()
                    environment.pop("WEBTOB_HOME", None)
                    if conflicting:
                        environment["WEBTOB_HOME"] = str(root / "another installation")
                        Path(environment["WEBTOB_HOME"]).mkdir()
                        scenario_expected["WEB-07"] = "MANUAL"
                    if malformed:
                        config.write_text("node: [\n", encoding="utf-8")
                        scenario_expected = dict.fromkeys(expected, "MANUAL")
                        scenario_expected["WEB-07"] = "VULNERABLE"
                    subprocess.run(
                        ["bash", checks / RUNNER], env=environment, capture_output=True,
                        text=True, check=True, timeout=30,
                    )
                    report, = checks.glob("results/*/*_all_results_*.json")
                    data = json.loads(report.read_text(encoding="utf-8"))
                    self.assertEqual(data["total_items"], 20)
                    self.assertEqual(data["error_items"], 0)
                    items = {row["item_id"]: row for row in data["items"]}
                    self.assertEqual(len(data["items"]), 20)
                    self.assertEqual({item: row["final_result"] for item, row in items.items()}, scenario_expected)
                    statuses = {"GOOD": "양호", "VULNERABLE": "취약", "MANUAL": "수동진단", "N/A": "N/A"}
                    self.assertEqual(
                        {row["item_id"]: row["inspection"]["status"] for row in data["items"]},
                        {item_id: statuses[verdict] for item_id, verdict in scenario_expected.items()},
                    )
                    self.assertEqual(items["WEB-25"]["command_result"], version)
                    report.unlink()
