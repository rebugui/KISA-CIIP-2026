import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECK = Path(__file__).resolve().parents[1] / "lib" / "jeus_data_sources.py"


class JeusDataSourceTests(unittest.TestCase):
    def test_application_data_source_bindings_with_qualified_or_custom_names(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            app = root / "jeus-web-dd.xml"
            policy = root / "approved"
            domain.write_text("<domain><resources><data-source><export-name>db1</export-name>"
                              "</data-source></resources></domain>")
            policy.write_text("db1\n")
            domain.chmod(0o600)
            for kind, logical, export, mode, expected in (
                ("res-ref", "/jdbc/DB1", "db2", 0o600, "VULNERABLE"),
                ("res-env-ref", "java:comp/env/jdbc/DB1", "db2", 0o600, "VULNERABLE"),
                ("res-ref", "localDatabase", "db1", 0o644, "VULNERABLE"),
                ("res-ref", "localDatabase", "db1", 0o600, "GOOD"),
                ("res-ref", "jms/example", "jms/queue", 0o644, "GOOD"),
            ):
                with self.subTest(kind=kind, logical=logical, mode=mode):
                    app.write_text(f"<jeus-web-dd><{kind}><jndi-info><ref-name>{logical}</ref-name>"
                                   f"<export-name>{export}</export-name></jndi-info></{kind}></jeus-web-dd>")
                    app.chmod(mode)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain, app], text=True)
                    self.assertEqual(output.split()[0], expected)
                    self.assertNotIn(logical, output)

    def test_unresolved_application_references_require_review(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain, app, policy = (root / name for name in ("domain.xml", "jeus-web-dd.xml", "approved"))
            domain.write_text("<domain/>")
            domain.chmod(0o600)
            policy.write_text("")
            for binding in ("<res-ref/>", "<res-env-ref><jndi-info/></res-env-ref>"):
                with self.subTest(binding=binding):
                    app.write_text(f"<jeus-web-dd>{binding}</jeus-web-dd>")
                    app.chmod(0o600)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain, app], text=True)
                    self.assertEqual(output.split()[0], "MANUAL")

    def test_unresolved_reference_does_not_hide_independent_exposure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain, app, policy = (root / name for name in ("domain.xml", "jeus-web-dd.xml", "approved"))
            domain.write_text("<domain/>")
            domain.chmod(0o600)
            valid = "<res-ref><jndi-info><export-name>jdbc/sales</export-name></jndi-info></res-ref>"
            for bindings in (valid + "<res-ref/>", "<res-ref/>" + valid):
                app.write_text(f"<jeus-web-dd>{bindings}</jeus-web-dd>")
                for mode, approvals, expected in ((0o644, "jdbc/sales", "VULNERABLE 1 1 0 1"),
                                                  (0o600, "", "VULNERABLE 1 0 1 1")):
                    with self.subTest(mode=mode, bindings=bindings):
                        policy.write_text(approvals)
                        app.chmod(mode)
                        output = subprocess.check_output([sys.executable, CHECK, policy, domain, app], text=True)
                        self.assertEqual(output.strip(), expected)

    def test_distinct_definitions_cannot_share_one_export_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            definitions = "".join(
                f"<database><data-source-id>{name}</data-source-id>"
                "<export-name>jdbc/shared</export-name></database>"
                for name in ("sales", "inventory")
            )
            domain.write_text(f"<domain><resources><data-source>{definitions}</data-source></resources></domain>")
            domain.chmod(0o600)
            policy = root / "approved"
            policy.write_text("jdbc/shared\n")
            result = subprocess.check_output([sys.executable, CHECK, policy, domain], text=True)
            self.assertEqual(result.split()[0], "MANUAL")

    def test_conflicting_export_names_are_not_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            domain.write_text(
                "<domain><resources><data-source><database>"
                "<data-source-id>sales</data-source-id><export-name>jdbc/sales</export-name>"
                "<export-name>jdbc/unapproved</export-name></database></data-source></resources></domain>",
            )
            domain.chmod(0o600)
            policy = root / "approved"
            policy.write_text("jdbc/sales\n")
            result = subprocess.check_output([sys.executable, CHECK, policy, domain], text=True)
            self.assertEqual(result.split()[0], "MANUAL")
            self.assertNotIn("jdbc/unapproved", result)
            domain.chmod(0o644)
            result = subprocess.check_output([sys.executable, CHECK, policy, domain], text=True)
            self.assertEqual(result.strip(), "VULNERABLE 0 1 0 1")

    def test_permission_and_approval(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            domain.write_text("<domain><resources><data-source><data-source-id>sales</data-source-id>"
                              "<export-name>jdbc/sales</export-name><password>fixture-only</password>"
                              "</data-source></resources></domain>")
            app = root / "jeus-web-dd.xml"
            app.write_text("<jeus-web-dd><res-ref><jndi-info><ref-name>jdbc/local</ref-name>"
                           "<export-name>jdbc/sales</export-name></jndi-info></res-ref></jeus-web-dd>")
            policy = root / "approved"
            app.chmod(0o600)
            for mode, approved, expected in (
                (0o600, "jdbc/sales\n", "GOOD"),
                (0o640, "jdbc/sales\n", "VULNERABLE"),
                (0o600, "", "VULNERABLE"),
            ):
                with self.subTest(mode=mode, expected=expected):
                    os.chmod(domain, mode)
                    policy.write_text(approved)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain, app], text=True)
                    self.assertEqual(output.split()[0], expected)
                    self.assertNotIn("fixture-only", output)
                    self.assertNotIn("jdbc/sales", output)

    def test_official_nested_database_definitions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            domain.write_text(
                '<domain xmlns="http://www.tmaxsoft.com/xml/ns/jeus"><resources><data-source>'
                '<database><data-source-id>sales</data-source-id><export-name>jdbc/sales</export-name>'
                '<password>fixture-secret</password></database>'
                '<database><data-source-id>inventory</data-source-id></database>'
                '</data-source></resources></domain>'
            )
            domain.chmod(0o600)
            policy = root / "approved"
            for approvals, verdict in (
                ("jdbc/sales\ninventory\n", "GOOD"),
                ("jdbc/sales\n", "VULNERABLE"),
            ):
                with self.subTest(verdict=verdict):
                    policy.write_text(approvals)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain], text=True)
                    self.assertEqual(output.split()[0], verdict)
                    self.assertNotIn("fixture-secret", output)

    def test_cluster_definitions_are_distinct_from_component_references(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            domain.write_text(
                '<domain xmlns="http://www.tmaxsoft.com/xml/ns/jeus">'
                '<servers><server><data-sources><data-source>sales</data-source>'
                '</data-sources></server></servers>'
                '<resources><data-source>'
                '<database><data-source-id>sales</data-source-id><export-name>jdbc/sales</export-name></database>'
                '<cluster-ds><data-source-id>cluster1</data-source-id><export-name>jdbc/cluster</export-name>'
                '<component-data-sources><data-source>sales</data-source></component-data-sources>'
                '</cluster-ds></data-source></resources></domain>'
            )
            domain.chmod(0o600)
            policy = root / "approved"
            for approvals, expected in (
                ("jdbc/sales\njdbc/cluster\n", "GOOD 1 0 0 0"),
                ("jdbc/sales\n", "VULNERABLE 1 0 1 0"),
            ):
                with self.subTest(approvals=approvals):
                    policy.write_text(approvals)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain], text=True)
                    self.assertEqual(output.strip(), expected)

    def test_missing_policy_does_not_hide_file_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain = root / "domain.xml"
            domain.write_text("<domain><resources><data-source><database>"
                              "<data-source-id>sales</data-source-id>"
                              "</database></data-source></resources></domain>")
            for mode, expected in ((0o644, "VULNERABLE 1 1 0 1"), (0o600, "MANUAL 1 0 0 1")):
                with self.subTest(mode=oct(mode)):
                    domain.chmod(mode)
                    result = subprocess.check_output(
                        [sys.executable, CHECK, root / "unavailable", domain], text=True
                    )
                    self.assertEqual(result.strip(), expected)

    def test_mixed_namespaces_require_review(self):
        namespace = 'xmlns="http://www.tmaxsoft.com/xml/ns/jeus"'
        unqualified = 'xmlns=""'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            domain, app, policy = (root / name for name in ("domain.xml", "jeus-web-dd.xml", "approved"))
            policy.write_text("jdbc/sales\n")
            for location in ("resources", "data-source", "database", "export-name",
                             "res-ref", "jndi-info", "ref-name"):
                with self.subTest(location=location):
                    domain_xml = (
                        f'<domain {namespace}><resources><data-source><database>'
                        '<data-source-id>sales</data-source-id><export-name>jdbc/sales</export-name>'
                        '</database></data-source></resources></domain>'
                    )
                    app_xml = (
                        f'<jeus-web-dd {namespace}><res-ref><jndi-info><ref-name>jdbc/local</ref-name>'
                        '<export-name>jdbc/sales</export-name></jndi-info></res-ref></jeus-web-dd>'
                    )
                    if location in ("res-ref", "jndi-info", "ref-name"):
                        app_xml = app_xml.replace(f"<{location}>", f"<{location} {unqualified}>")
                    else:
                        domain_xml = domain_xml.replace(f"<{location}>", f"<{location} {unqualified}>")
                    for path, content in ((domain, domain_xml), (app, app_xml)):
                        path.write_text(content)
                        path.chmod(0o600)
                    output = subprocess.check_output([sys.executable, CHECK, policy, domain, app], text=True)
                    self.assertEqual(output.strip(), "MANUAL 1 0 0 1")
