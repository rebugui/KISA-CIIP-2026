import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = Path("03.웹서버/JEUS/WEB04_check.sh")


class JeusDirectoryIndexingTests(unittest.TestCase):
    def test_descriptor_modes_and_invalid_xml(self):
        for descriptor, expected in (
            ("<jeus-web-dd><allow-indexing>false</allow-indexing></jeus-web-dd>", "GOOD"),
            ("<jeus-web-dd><!-- <allow-indexing>true</allow-indexing> --></jeus-web-dd>", "GOOD"),
            ('<jeus-web-dd xmlns="http://www.tmaxsoft.com/xml/ns/jeus"><allow-indexing>'
             '<directory>/images/</directory></allow-indexing></jeus-web-dd>', "VULNERABLE"),
            ('<jeus:jeus-web-dd xmlns:jeus="http://www.tmaxsoft.com/xml/ns/jeus" version="21">'
             '<jeus:allow-indexing/></jeus:jeus-web-dd>', "GOOD"),
            ('<jeus:jeus-web-dd xmlns:jeus="http://www.tmaxsoft.com/xml/ns/jeus">'
             '<allow-indexing><directory>/images/</directory></allow-indexing></jeus:jeus-web-dd>', "MANUAL"),
            ('<jeus-web-dd xmlns="http://www.tmaxsoft.com/xml/ns/jeus" xmlns:other="urn:other">'
             '<allow-indexing/><other:allow-indexing/></jeus-web-dd>', "MANUAL"),
            ('<jeus-web-dd><allow-indexing enabled="true"/></jeus-web-dd>', "MANUAL"),
            ('<jeus-web-dd><allow-indexing><directory enabled="true">/images/</directory>'
             '</allow-indexing></jeus-web-dd>', "MANUAL"),
            ('<jeus-web-dd xmlns="http://www.tmaxsoft.com/xml/ns/jeus">'
             '<allow-indexing><directory>/images/</directory>unknown</allow-indexing></jeus-web-dd>', "MANUAL"),
            ("<jeus-web-dd><allow-indexing>unexpected</allow-indexing></jeus-web-dd>", "MANUAL"),
            ("<!DOCTYPE jeus-web-dd><jeus-web-dd/>", "MANUAL"),
            ("<jeus-web-dd>", "MANUAL"),
        ):
            with self.subTest(descriptor=descriptor), tempfile.TemporaryDirectory() as temporary:
                workspace = Path(temporary)
                script = workspace / SCRIPT
                script.parent.mkdir(parents=True)
                shutil.copy2(ROOT / SCRIPT, script)
                shutil.copytree(ROOT / "lib", workspace / "lib")
                config = workspace / "jeus-web-dd.xml"
                config.write_text(descriptor, encoding="utf-8")
                process = subprocess.run(
                    ["bash", str(script), str(config)], env={**os.environ, "WS_RUNALL_MODE": "1"},
                    capture_output=True, check=True, text=True, timeout=10,
                )
                result = json.loads(process.stdout)
                self.assertEqual(result["item_id"], "WEB-04")
                self.assertEqual(result["final_result"], expected)
