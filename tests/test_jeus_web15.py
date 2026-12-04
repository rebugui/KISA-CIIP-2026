import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


CHECKER = Path(__file__).resolve().parents[1] / "lib" / "jeus_servlet_mappings.py"


class JeusServletMappingTests(unittest.TestCase):
    def test_confirmed_unapproved_mapping_survives_an_incomplete_descriptor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            approved = root / "approved.tsv"
            approved.write_text("jsp\t/allowed\n", encoding="utf-8")
            descriptor = root / "web.xml"
            descriptor.write_text(
                "<web-app><servlet-mapping><servlet-name>jsp</servlet-name>"
                "<url-pattern>/unapproved</url-pattern></servlet-mapping></web-app>",
                encoding="utf-8",
            )
            fragment = root / "web-fragment.xml"
            fragment.write_text("<web-fragment>", encoding="utf-8")
            output = subprocess.check_output(
                [sys.executable, CHECKER, approved, descriptor, fragment], text=True,
            )
            self.assertEqual(output.strip(), "VULNERABLE 1 1 1 1")
            self.assertNotIn("/unapproved", output)

    def test_approved_servlet_mappings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            descriptor = root / "web.xml"
            approved = root / "approved.tsv"
            mapping = ("<servlet-mapping><servlet-name>jsp</servlet-name>"
                       "<url-pattern>/welcome</url-pattern><url-pattern>*.jsp</url-pattern></servlet-mapping>")
            for contents, entries, expected in (
                (mapping, "jsp\t/welcome\njsp\t*.jsp\n", "GOOD"),
                (mapping, "jsp\t*.jsp\n", "VULNERABLE"),
                (f"<!--{mapping}-->", "", "GOOD"),
                ("<servlet-mapping><servlet-name>jsp</servlet-name></servlet-mapping>", "", "MANUAL"),
                (mapping, "jsp\t*.jsp\ninvalid\n", "MANUAL"),
                (mapping.replace("jsp</servlet-name>", "jsp<unknown/></servlet-name>"),
                 "jsp\t/welcome\njsp\t*.jsp\n", "MANUAL"),
            ):
                with self.subTest(expected=expected):
                    descriptor.write_text(f'<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">{contents}</web-app>')
                    approved.write_text(entries)
                    response = subprocess.check_output([sys.executable, CHECKER, approved, descriptor], text=True)
                    self.assertEqual(response.split()[0], expected)
                    self.assertNotIn("/welcome", response)

    def test_servlet_descriptor_namespaces(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            descriptor = root / "web.xml"
            approved = root / "approved.tsv"
            approved.write_text("jsp\t/welcome\n")
            mapping = ("<servlet-mapping><servlet-name>jsp</servlet-name>"
                       "<url-pattern>/welcome</url-pattern></servlet-mapping>")
            for wrapper, content, expected in (
                ('<web-app xmlns="http://java.sun.com/xml/ns/j2ee">', mapping, "GOOD"),
                ('<web-app xmlns="http://java.sun.com/xml/ns/javaee">', mapping, "GOOD"),
                ('<web-fragment xmlns="http://xmlns.jcp.org/xml/ns/javaee">', mapping, "GOOD"),
                ('<web-app xmlns="urn:other">', "", "MANUAL"),
                ('<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">',
                 mapping.replace("<servlet-mapping>", '<servlet-mapping xmlns="urn:other">'), "MANUAL"),
                ('<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee">',
                 mapping.replace("</servlet-mapping>",
                                 '<url-pattern xmlns="urn:other">/unreviewed</url-pattern></servlet-mapping>'),
                 "MANUAL"),
            ):
                with self.subTest(wrapper=wrapper, content=content):
                    root_name = wrapper.split()[0][1:]
                    descriptor.write_text(wrapper + content + f"</{root_name}>")
                    result = subprocess.check_output([sys.executable, CHECKER, approved, descriptor], text=True)
                    self.assertEqual(result.split()[0], expected)
