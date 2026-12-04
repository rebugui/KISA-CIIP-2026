import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")
SCRIPT = ROOT / "03.웹서버/IIS/WEB16_check.ps1"


@unittest.skipUnless(POWERSHELL, "PowerShell is needed to exercise IIS WEB-16")
class IISHeaderEvidenceTests(unittest.TestCase):
    def test_multiple_bindings_and_incomplete_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            safe = root / "site a.headers"
            exposed = root / "site b.headers"
            mvc = root / "site mvc.headers"
            for path, server in ((safe, "Microsoft-IIS"), (exposed, "Microsoft-IIS/10.0")):
                path.write_text(
                    f"HTTP/1.1 200 OK\nServer: {server}\n\nHTTP/1.1 404 Not Found\n\n",
                    encoding="utf-8",
                )
            mvc.write_bytes(b"HTTP/1.1 200 OK\r\nX-AspNetMvc-Version: 5.2\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n")
            for value, expected in (
                ("", "MANUAL"),
                (str(safe), "GOOD"),
                (json.dumps([str(safe), str(exposed)]), "VULNERABLE"),
                (str(mvc), "VULNERABLE"),
                (json.dumps([str(safe), ""]), "MANUAL"),
            ):
                with self.subTest(expected=expected, evidence=value):
                    result = subprocess.run(
                        [POWERSHELL, "-NoProfile", "-Command",
                         '& $env:CIIP_IIS_TEST_SCRIPT 6>$null'],
                        env={**os.environ, "WS_RUNALL_MODE": "1",
                             "CIIP_IIS_TEST_SCRIPT": str(SCRIPT), "CIIP_IIS_RESPONSE_HEADERS": value},
                        capture_output=True, text=True, encoding="utf-8", check=True, timeout=20,
                    )
                    data = json.loads(result.stdout)
                    self.assertEqual(data["item_id"], "WEB-16")
                    self.assertEqual(data["final_result"], expected)
