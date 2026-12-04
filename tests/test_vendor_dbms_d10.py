import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VendorDbmsNetworkRestrictionTests(unittest.TestCase):
    def test_applied_ip_rule_semantics(self):
        for product, configuration, expected in (
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,255.255.255.0\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0", "GOOD"),
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,255.255.255.0", "VULNERABLE"),
            ("Altibase", "ACCESS_LIST=permit,0.0.0.0,0.0.0.0\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0", "VULNERABLE"),
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,0.0.0.255\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0", "MANUAL"),
            ("Altibase", "ACCESS_LIST=deny,192.0.2.1,255.255.255.255\n"
                         "ACCESS_LIST=permit,0.0.0.0,0.0.0.0", "VULNERABLE"),
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,255.255.255.0\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0\n"
                         "ACCESS_LIST=permit,0.0.0.0,0.0.0.0", "MANUAL"),
            ("Altibase", "ACCESS_LIST=deny,192.0.2.1,255.255.255.255\n"
                         "ACCESS_LIST=permit,0.0.0.0,128.0.0.0\n"
                         "ACCESS_LIST=permit,128.0.0.0,128.0.0.0", "VULNERABLE"),
            ("Altibase", "ACCESS_LIST=deny,128.0.0.0,128.0.0.0\n"
                         "ACCESS_LIST=permit,0.0.0.0,128.0.0.0\n"
                         "ACCESS_LIST=permit,128.0.0.0,128.0.0.0", "MANUAL"),
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,24\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0", "MANUAL"),
            ("Altibase", "ACCESS_LIST=permit,192.0.2.0,255.255.255.0,１２\n"
                         "ACCESS_LIST=deny,0.0.0.0,0.0.0.0", "MANUAL"),
            ("Altibase", "ACCESS_LIST_FILE=/etc/acl.conf", "MANUAL"),
            ("Tibero", 'LSNR_INVITED_IP="192.0.2.1;192.0.2.0/24"\n'
                       'LSNR_DENIED_IP="192.0.2.2"', "GOOD"),
            ("Tibero", "LSNR_INVITED_IP=0.0.0.0/1;128.0.0.0/1", "VULNERABLE"),
            ("Tibero", "LSNR_DENIED_IP=192.0.2.1", "MANUAL"),
            ("Tibero", "LSNR_INVITED_IP_FILE=/etc/allowed", "MANUAL"),
            ("Tibero", "LSNR_INVITED_IP=bad-input", "MANUAL"),
        ):
            with self.subTest(product=product, config=configuration), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                relative = Path("08.DBMS") / product / "D10_check.sh"
                script = root / relative
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / relative, script)
                shutil.copytree(ROOT / "lib", root / "lib")
                config = root / "settings"
                config.write_text(configuration, encoding="utf-8")
                output = subprocess.run(
                    ["bash", str(script), str(config)],
                    env={**os.environ, "DBMS_RUNALL_MODE": "1",
                         "CIIP_D10_ADDRESS_FAMILY": "ipv4", "CIIP_D10_ACTIVE_CONFIG": "1"},
                    capture_output=True, text=True, timeout=10, check=True,
                ).stdout
                result = json.loads(output)
                self.assertEqual(result["item_id"], "D-10")
                self.assertEqual(result["final_result"], expected)
                self.assertNotIn("192.0.2.", output)
                if expected == "GOOD":
                    inactive = subprocess.check_output(
                        ["bash", str(script), str(config)],
                        env={**os.environ, "DBMS_RUNALL_MODE": "1",
                             "CIIP_D10_ADDRESS_FAMILY": "ipv4", "CIIP_D10_ACTIVE_CONFIG": "0"},
                        text=True, timeout=10,
                    )
                    report = json.loads(inactive)
                    self.assertEqual(report["final_result"], "MANUAL")
                    self.assertEqual(report["command_result"], "")

    def test_altibase_rule_order_changed_between_engine_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "altibase.properties"
            config.write_text(
                "ACCESS_LIST=deny,0.0.0.0,0.0.0.0\n"
                "ACCESS_LIST=permit,0.0.0.0,128.0.0.0\n"
                "ACCESS_LIST=permit,128.0.0.0,128.0.0.0\n",
                encoding="utf-8",
            )
            command = ["python3", ROOT / "lib/dbms_access_policy.py", "Altibase", "ipv4", config]
            for order, expected in (("", "MANUAL 3"), ("first-match", "GOOD 3"),
                                    ("permit-priority", "VULNERABLE 3")):
                with self.subTest(order=order):
                    env = {**os.environ, "CIIP_ALTIBASE_ACCESS_RULE_ORDER": order}
                    result = subprocess.check_output(command, env=env, text=True, timeout=10)
                    self.assertEqual(result.strip(), expected)

    def test_altibase_external_list_overrides_inline_rules_for_both_families(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "altibase.properties"
            config.write_text(
                "ACCESS_LIST=permit,0.0.0.0,0.0.0.0\nACCESS_LIST_FILE=/listener/access.list\n",
                encoding="utf-8",
            )
            external = root / "access.list"
            ipv4 = "permit,192.0.2.0,255.255.255.0\ndeny,0.0.0.0,0.0.0.0\n"
            command = ["python3", ROOT / "lib/dbms_access_policy.py", "Altibase", "both", config]
            for content, expected in (
                (ipv4, "VULNERABLE 2"),
                (ipv4 + "permit,2001:db8::,32\ndeny,::,0\n", "GOOD 4"),
            ):
                with self.subTest(content=content):
                    external.write_text(content, encoding="utf-8")
                    result = subprocess.check_output([*command, external], text=True, timeout=10)
                    self.assertEqual(result.strip(), expected)
            result = subprocess.check_output(command, text=True, timeout=10)
            self.assertEqual(result.strip(), "MANUAL 0")

    def test_altibase_external_list_requires_an_absolute_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "altibase.properties"
            external = root / "copied-acl"
            external.write_text(
                "permit,192.0.2.0,255.255.255.0\ndeny,0.0.0.0,0.0.0.0\n",
                encoding="utf-8",
            )
            command = ["python3", ROOT / "lib/dbms_access_policy.py", "Altibase", "ipv4", config, external]
            for reference, expected in (("access.list", "MANUAL 0"), ("/listener/access.list", "GOOD 2")):
                with self.subTest(reference=reference):
                    config.write_text(f"ACCESS_LIST_FILE={reference}\n", encoding="utf-8")
                    result = subprocess.check_output(command, text=True, timeout=10)
                    self.assertEqual(result.strip(), expected)

    def test_altibase_scope_must_match_the_configured_ip_stack(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "altibase.properties"
            v4 = ("ACCESS_LIST=permit,192.0.2.1,255.255.255.255\n"
                  "ACCESS_LIST=deny,0.0.0.0,0.0.0.0\n")
            v6 = ("ACCESS_LIST=permit,2001:db8::1,128\n"
                  "ACCESS_LIST=deny,::,0\n")
            for stack, scope, rules, expected in (
                ("0", "ipv4", v4, "GOOD 2"),
                ("1", "both", v4 + v6, "GOOD 4"),
                ("1", "both", v4, "VULNERABLE 2"),
                ("1", "ipv4", v4, "MANUAL 0"),
                ("1", "ipv6", v6, "MANUAL 0"),
                ("2", "ipv6", v6, "GOOD 2"),
                ("0", "both", v4, "MANUAL 0"),
                ("3", "ipv4", v4, "MANUAL 0"),
                ("0\nNET_CONN_IP_STACK=1", "ipv4", v4, "MANUAL 0"),
            ):
                with self.subTest(stack=stack, scope=scope):
                    config.write_text(f"NET_CONN_IP_STACK={stack}\n{rules}", encoding="utf-8")
                    result = subprocess.check_output(
                        ["python3", ROOT / "lib/dbms_access_policy.py", "Altibase", scope, config],
                        text=True, timeout=10,
                    )
                    self.assertEqual(result.strip(), expected)

    def test_tibero_external_invited_list(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "tibero.tip"
            config.write_text("LSNR_INVITED_IP_FILE=/listener/invited.list\n", encoding="utf-8")
            invited = root / "invited.list"
            checker = ROOT / "lib/dbms_access_policy.py"
            for content, expected in (
                ("192.0.2.1\n198.51.100.2\n", "GOOD 2"),
                ("192.0.2.1;198.51.100.2\n", "GOOD 2"),
                ("192.0.2.1;198.51.100.2\n203.0.113.3\n", "GOOD 3"),
                ("0.0.0.0/1;128.0.0.0/1\n", "VULNERABLE 2"),
                ("192.0.2.1/255.255.255.0\n", "MANUAL 0"),
                ("0.0.0.0/1\n128.0.0.0/1\n", "VULNERABLE 2"),
                ("192.0.2.1,198.51.100.2\n", "MANUAL 0"),
            ):
                with self.subTest(content=content):
                    invited.write_text(content, encoding="utf-8")
                    result = subprocess.check_output(
                        ["python3", checker, "Tibero", "ipv4", config, invited], text=True, timeout=10,
                    )
                    self.assertEqual(result.strip(), expected)

    def test_tibero_invited_list_requires_vendor_parameter_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = root / "tibero.tip"
            invited = root / "invited.list"
            invited.write_text("192.0.2.1\n", encoding="utf-8")
            command = ["python3", ROOT / "lib/dbms_access_policy.py", "Tibero", "ipv4", config]
            tail = ";".join(f"192.0.2.{index}" for index in range(2, 25))
            allowed = f"192.0.3.91;{tail}"
            too_long = f"192.0.3.101;{tail}"
            self.assertEqual((len(allowed), len(too_long)), (255, 256))
            for setting, args, expected in (
                ("LSNR_INVITED_IP_FILE=/listener/invited.list", [invited], "GOOD 1"),
                ("LSNR_INVITED_IP_FILE=invited.list", [invited], "MANUAL 0"),
                (f'LSNR_INVITED_IP="{allowed}"', [], "GOOD 24"),
                (f'LSNR_INVITED_IP="{too_long}"', [], "MANUAL 0"),
            ):
                with self.subTest(setting=setting):
                    config.write_text(setting + "\n", encoding="utf-8")
                    result = subprocess.check_output([*command, *args], text=True, timeout=10)
                    self.assertEqual(result.strip(), expected)
