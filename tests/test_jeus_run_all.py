import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
JEUS = Path("03.웹서버/JEUS")
RUNNER = "03.웹서버_JEUS_run_all.sh"


class JeusBatchTests(unittest.TestCase):
    def test_multiple_application_descriptors(self):
        roster = (
            "WEB-01", "WEB-02", "WEB-03", "WEB-04", "WEB-07", "WEB-08",
            "WEB-09", "WEB-10", "WEB-11", "WEB-12", "WEB-13", "WEB-14",
            "WEB-15", "WEB-16", "WEB-22", "WEB-24", "WEB-25", "WEB-26",
        )
        safe = "<jeus-web-dd><allow-indexing>false</allow-indexing></jeus-web-dd>"
        active = (
            "<jeus-web-dd><allow-indexing>true</allow-indexing><aliasing><alias>"
            "<alias-name>/images/</alias-name><real-path>/srv/images/</real-path>"
            "</alias></aliasing></jeus-web-dd>"
        )
        for descriptor, route, second_web, verdict, mixed_indexing, mapping_scope in (
            (safe, "/approved", "<web-app/>", "GOOD", False, "complete"),
            (safe, "/approved", "<web-app/>", "GOOD", False, ""),
            (active, "/other", "<web-app/>", "VULNERABLE", False, ""),
            ("<jeus-web-dd>", "/approved", "<web-app>", "MANUAL", False, "complete"),
            (active, "/other", "<web-app/>", "VULNERABLE", True, "complete"),
        ):
            with self.subTest(verdict=verdict, mixed_indexing=mixed_indexing, mapping_scope=mapping_scope), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                checks = root / JEUS
                shutil.copytree(ROOT / JEUS, checks, ignore=shutil.ignore_patterns("results"))
                shutil.copytree(ROOT / "lib", root / "lib")
                first, second = root / "app one", root / "app two"
                first.mkdir()
                second.mkdir()
                mappings = root / "approved mappings"
                mappings.write_text("demo\t/approved\n", encoding="utf-8")
                descriptors = [str(app / "jeus-web-dd.xml") for app in (first, second)]
                Path(descriptors[0]).write_text(safe, encoding="utf-8")
                Path(descriptors[1]).write_text(descriptor, encoding="utf-8")
                (first / "web.xml").write_text(
                    "<web-app><servlet-mapping><servlet-name>demo</servlet-name>"
                    f"<url-pattern>{route}</url-pattern></servlet-mapping></web-app>",
                    encoding="utf-8",
                )
                (second / "web.xml").write_text(second_web, encoding="utf-8")
                embedded = root / "webserver"
                (embedded / "service").mkdir(parents=True)
                (embedded / "docs").mkdir()
                engine = root / "ws_engine.m"
                if verdict == "MANUAL":
                    engine.write_text("*NODE", encoding="utf-8")
                else:
                    docroot = "service" if verdict == "GOOD" else "docs"
                    engine.write_text(f'*NODE example DOCROOT="{docroot}"\n', encoding="utf-8")
                arguments = root / "args.json"
                indexing_descriptors = descriptors
                if mixed_indexing:
                    incomplete = root / "incomplete.xml"
                    incomplete.write_text("<jeus-web-dd>", encoding="utf-8")
                    indexing_descriptors = [str(incomplete), *descriptors]
                arguments.write_text(json.dumps({
                    "WEB-04": indexing_descriptors,
                    "WEB-11": [str(engine), "--approved-root", str(embedded / "service")],
                    "WEB-12": [*descriptors, "--document-root", str(first), "--document-root", str(second)],
                    "WEB-15": [str(app / "web.xml") for app in (first, second)],
                }), encoding="utf-8")
                env = {key: value for key, value in os.environ.items() if not key.startswith("CIIP_")}
                env.update({
                    "JEUS_HOME": str(root),
                    "JEUS_WSDIR": "",
                    "CIIP_JEUS_APPROVED_SERVLET_MAPPINGS": str(mappings),
                    "CIIP_JEUS_MAPPING_SCOPE": mapping_scope,
                    "CIIP_RUN_ALL_ARGUMENTS": str(arguments),
                })
                subprocess.run(
                    ["bash", checks / RUNNER], env=env, capture_output=True, text=True, check=True, timeout=30,
                )
                report, = checks.glob("results/*/*_all_results_*.json")
                data = json.loads(report.read_text(encoding="utf-8"))
                expected = dict.fromkeys(roster, "MANUAL")
                expected.update(dict.fromkeys(("WEB-04", "WEB-11", "WEB-12", "WEB-15"), verdict))
                if verdict == "GOOD" and not mapping_scope:
                    expected["WEB-15"] = "MANUAL"
                self.assertEqual(data["total_items"], len(roster))
                self.assertEqual(data["error_items"], 0)
                self.assertEqual(len(data["items"]), len(roster))
                self.assertEqual({row["item_id"]: row["final_result"] for row in data["items"]}, expected)
                statuses = {"GOOD": "양호", "VULNERABLE": "취약", "MANUAL": "수동진단", "N/A": "N/A"}
                self.assertEqual(
                    {row["item_id"]: row["inspection"]["status"] for row in data["items"]},
                    {item_id: statuses[verdict] for item_id, verdict in expected.items()},
                )
                if mixed_indexing:
                    indexing = next(row for row in data["items"] if row["item_id"] == "WEB-04")
                    self.assertIn("리스팅 허용 1개, 확인 불가 1개", indexing["command_result"])
