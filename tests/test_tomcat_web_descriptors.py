import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECKER = Path(__file__).resolve().parents[1] / "lib" / "tomcat_web_descriptors.py"


class TomcatDescriptorTests(unittest.TestCase):
    def verdict(self, mode, *descriptors):
        with tempfile.TemporaryDirectory() as directory:
            paths = []
            for index, descriptor in enumerate(descriptors):
                path = Path(directory) / f"web-{index}.xml"
                path.write_text(descriptor, encoding="utf-8")
                paths.append(path)
            result = subprocess.check_output(
                [sys.executable, CHECKER, mode, "complete", *paths], text=True
            )
            return result.split()[0]

    def test_active_listings_after_other_parameters(self):
        self.assertEqual(self.verdict("listings", """
            <web-app xmlns="https://jakarta.ee/xml/ns/jakartaee"><servlet>
              <servlet-name>default</servlet-name>
              <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>
              <init-param><param-name>debug</param-name><param-value>0</param-value></init-param>
              <init-param><param-name>listings</param-name><param-value>true</param-value></init-param>
            </servlet></web-app>
        """), "VULNERABLE")

    def test_commented_configuration_is_inactive(self):
        self.assertEqual(self.verdict("cgi", """
            <web-app><!--
              <servlet-mapping><servlet-name>cgi</servlet-name><url-pattern>/cgi/*</url-pattern></servlet-mapping>
            --></web-app>
        """), "GOOD")

    def test_cgi_mapping_requires_review(self):
        self.assertEqual(self.verdict("cgi", """
            <web-app><servlet><servlet-name>scripts</servlet-name>
              <servlet-class>org.apache.catalina.servlets.CGIServlet</servlet-class>
            </servlet></web-app>
        """, """
            <web-app><servlet-mapping><servlet-name>scripts</servlet-name>
              <url-pattern>/cgi/*</url-pattern>
            </servlet-mapping></web-app>
        """), "MANUAL")

    def test_conflicting_listings_settings_require_review(self):
        template = """
            <web-app><servlet><servlet-name>default</servlet-name>
              <init-param><param-name>listings</param-name><param-value>{}</param-value></init-param>
            </servlet></web-app>
        """
        self.assertEqual(
            self.verdict("listings", template.format("true"), template.format("false")),
            "MANUAL",
        )

    def test_dtd_and_malformed_input_require_review(self):
        for document in ("<!DOCTYPE web-app><web-app/>", "<web-app>"):
            with self.subTest(document=document):
                self.assertEqual(self.verdict("listings", document), "MANUAL")

    def test_context_link_settings(self):
        self.assertEqual(self.verdict("links", '<Context><Resources allowLinking="true"/></Context>'), "VULNERABLE")
        self.assertEqual(self.verdict("links", '<Context><Resources allowLinking="false"/></Context>'), "GOOD")
        self.assertEqual(self.verdict("links", '<Context allowLinking="true"/>'), "MANUAL")

    def test_active_mapping_requires_approval_review(self):
        self.assertEqual(self.verdict("mappings", "<web-app/>"), "GOOD")
        self.assertEqual(self.verdict("mappings", """
            <web-app><servlet-mapping><servlet-name>jsp</servlet-name>
            <url-pattern>*.jsp</url-pattern></servlet-mapping></web-app>
        """), "MANUAL")

    def test_data_source_descriptor_mode(self):
        fixture = ('<Server><GlobalNamingResources>'
                   '<Resource name="jdbc/fixture" type="javax.sql.DataSource" />'
                   '</GlobalNamingResources></Server>')
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "server.xml"
            path.write_text(fixture)
            for mode, verdict in ((0o600, "GOOD"), (0o644, "VULNERABLE")):
                with self.subTest(mode=mode):
                    path.chmod(mode)
                    result = subprocess.check_output(
                        [sys.executable, CHECKER, "datasources", "complete", path], text=True
                    )
                    self.assertEqual(result.split()[0], verdict)
