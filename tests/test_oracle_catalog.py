import os
from pathlib import Path
import subprocess
import tempfile
import unittest

LIBRARY = Path(__file__).resolve().parents[1] / "lib" / "oracle_catalog.sh"


class OracleCatalogConnectionTests(unittest.TestCase):
    def test_read_only_query_uses_stdin_and_preserves_client_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            workspace = Path(temporary)
            mock = workspace / "sqlplus"
            mock.write_text(
                '#!/bin/sh\n[ "$*" = "-L -s /nolog" ] || exit 99\n'
                '[ -z "${DBMS_PASSWORD+x}" ] || exit 98\n'
                'cat >"$SQL_CAPTURE"\nprintf "one row\\n"\nexit "$SQL_EXIT"\n',
                encoding="utf-8",
            )
            mock.chmod(0o755)
            capture = workspace / "input"
            env = {
                **os.environ, "PATH": f"{workspace}:{os.environ['PATH']}",
                "DBMS_HOST": "localhost", "DBMS_PORT": "1521", "DBMS_USER": "system",
                "DBMS_SID": "FREEPDB1", "DBMS_PASSWORD": "example&credential",
                "SQL_CAPTURE": str(capture), "SQL_EXIT": "7",
            }
            result = subprocess.run(
                ["bash", "-c", 'source "$1"; run_oracle_sql', "test", str(LIBRARY)],
                input="SELECT 1 FROM DUAL;\n", capture_output=True, text=True, env=env,
            )
            self.assertEqual(result.returncode, 7)
            self.assertEqual(result.stdout, "one row\n")
            sql = capture.read_text(encoding="utf-8")
            self.assertIn('CONNECT system/"example&credential"@//localhost:1521/FREEPDB1\n', sql)
            self.assertIn("SELECT 1 FROM DUAL;\n", sql)
