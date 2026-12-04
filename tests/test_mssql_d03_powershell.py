import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")

HARNESS = r"""
$env:DBMS_RUNALL_MODE = '1'
$env:COMPUTERNAME = 'fixture'
function Get-Service {
    foreach ($name in ($env:TEST_SERVICES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}
function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    $view = if ($env:TEST_VIEW) { $env:TEST_VIEW } else { 'sys.sql_logins' }
    if ($ServerInstance -ne 'fixture\AUDIT' -or $Database -ne 'master' -or
        $Query -notmatch [regex]::Escape($view)) { throw 'Unexpected catalog query' }
    if ($env:TEST_IS_D01 -and $Query -notmatch 'sid = 0x01') { throw 'Missing default login identity' }
    $env:TEST_CATALOG_QUERIED = '1'
    if ($env:TEST_COUNTS) { $env:TEST_COUNTS | ConvertFrom-Json }
}
$record = @(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    verdict = $record.final_result
    evidence = $record.command_result
    queried = $env:TEST_CATALOG_QUERIED
} | ConvertTo-Json -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-03 checks")
class MssqlD03PowerShellTests(unittest.TestCase):
    def test_policy_flags_and_missing_evidence(self):
        compliant = {"Total": 2, "PolicyOff": 0, "ExpiryOff": 0}
        for services, row, verdict, evidence, queried in (
            ("MSSQL$AUDIT", compliant, "MANUAL", "활성 SQL 로그인 2개, 정책 검사 비활성 0개, 만료 검사 비활성 0개", True),
            ("MSSQL$AUDIT", {**compliant, "ExpiryOff": 1}, "VULNERABLE",
             "활성 SQL 로그인 2개, 정책 검사 비활성 0개, 만료 검사 비활성 1개", True),
            ("MSSQL$AUDIT", {**compliant, "PolicyOff": 3}, "MANUAL", "", True),
            ("MSSQL$AUDIT", {"Total": 2, "PolicyOff": 0}, "MANUAL", "", True),
            ("MSSQL$AUDIT", None, "MANUAL", "", True),
            ("MSSQLSERVER,MSSQL$AUDIT", compliant, "MANUAL", "", False),
            ("SQLBrowser", compliant, "MANUAL", "", False),
        ):
            with self.subTest(services=services, row=row):
                env = dict(os.environ, TEST_SERVICES=services,
                           TEST_COUNTS="" if row is None else json.dumps(row),
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D03_check.ps1"))
                env.pop("TEST_CATALOG_QUERIED", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["verdict"], verdict)
                self.assertEqual(result["evidence"], evidence)
                self.assertEqual(bool(result["queried"]), queried)

    def test_d01_requires_the_builtin_default_login_state(self):
        for value, verdict, evidence in (
            ("DISABLED", "GOOD", "기본 SQL 관리자 로그인 비활성"),
            ("ACTIVE", "MANUAL", "기본 SQL 관리자 로그인 활성"),
            ("ACTIVE_POLICY_OFF", "MANUAL", "기본 SQL 관리자 로그인 활성 / 비밀번호 정책 검사 비활성"),
            ("disabled", "MANUAL", ""),
            (None, "MANUAL", ""),
        ):
            with self.subTest(state=value):
                env = dict(os.environ, TEST_SERVICES="MSSQL$AUDIT", TEST_IS_D01="1",
                           TEST_COUNTS="" if value is None else json.dumps({"LoginState": value}),
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D01_check.ps1"))
                env.pop("TEST_CATALOG_QUERIED", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result, {"verdict": verdict, "evidence": evidence, "queried": "1"})

    def test_d05_and_d09_use_policy_flags_and_require_host_review(self):
        for item in ("D05", "D09"):
            for services, row, verdict, evidence, queried in (
                ("MSSQL$AUDIT", {"Total": 2, "PolicyOff": 0, "ExpiryOff": 1}, "MANUAL",
                 "활성 SQL 로그인 2개, 비밀번호 정책 검사 비활성 0개", True),
                ("MSSQL$AUDIT", {"Total": 2, "PolicyOff": 1, "ExpiryOff": 1}, "VULNERABLE",
                 "활성 SQL 로그인 2개, 비밀번호 정책 검사 비활성 1개", True),
                ("MSSQL$AUDIT", None, "MANUAL", "", True),
                ("SQLBrowser", None, "MANUAL", "", False),
            ):
                with self.subTest(item=item, services=services, row=row):
                    env = dict(os.environ, TEST_SERVICES=services,
                               TEST_COUNTS="" if row is None else json.dumps(row),
                               TEST_CHECK=str(ROOT / f"08.DBMS/MSSQL/{item}_check.ps1"))
                    env.pop("TEST_CATALOG_QUERIED", None)
                    run = subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                        env=env, capture_output=True, text=True, check=True, timeout=20,
                    )
                    result = json.loads(run.stdout.splitlines()[-1])
                    self.assertEqual(result["verdict"], verdict)
                    self.assertEqual(result["evidence"], evidence)
                    self.assertEqual(bool(result["queried"]), queried)


    def test_d10_reports_listener_evidence_without_assuming_remote_access(self):
        for services, row, evidence, queried in (
            ("MSSQL$AUDIT", {"Total": 2, "Wildcard": 2}, "활성 T-SQL TCP 리스너 2개, 전체 인터페이스 바인딩 2개", True),
            ("MSSQL$AUDIT", {"Total": 1, "Wildcard": 0}, "활성 T-SQL TCP 리스너 1개, 전체 인터페이스 바인딩 0개", True),
            ("MSSQL$AUDIT", {"Total": 0, "Wildcard": 0}, "활성 T-SQL TCP 리스너 0개, 전체 인터페이스 바인딩 0개", True),
            ("MSSQL$AUDIT", {"Total": 1, "Wildcard": 2}, "", True),
            ("MSSQL$AUDIT", None, "", True),
            ("SQLBrowser", {"Total": 1, "Wildcard": 0}, "", False),
        ):
            with self.subTest(services=services, row=row):
                env = dict(os.environ, TEST_SERVICES=services, TEST_VIEW="sys.dm_tcp_listener_states",
                           TEST_COUNTS="" if row is None else json.dumps(row),
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D10_check.ps1"))
                env.pop("TEST_CATALOG_QUERIED", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["verdict"], "MANUAL")
                self.assertEqual(result["evidence"], evidence)
                self.assertEqual(bool(result["queried"]), queried)

    def test_d11_requires_complete_system_grant_counts(self):
        for services, row, evidence, queried in (
            ("MSSQL$AUDIT", {"Total": 0, "Broad": 0},
             "master sys 개체에 기록된 SELECT·EXECUTE 직접 부여 0건, public·guest 대상 0건", True),
            ("MSSQL$AUDIT", {"Total": 3, "Broad": 2},
             "master sys 개체에 기록된 SELECT·EXECUTE 직접 부여 3건, public·guest 대상 2건", True),
            ("MSSQL$AUDIT", {"Total": 1, "Broad": 2}, "", True),
            ("MSSQL$AUDIT", None, "", True),
            ("SQLBrowser", {"Total": 3, "Broad": 2}, "", False),
        ):
            with self.subTest(services=services, row=row):
                env = dict(os.environ, TEST_SERVICES=services, TEST_VIEW="sys.system_objects",
                           TEST_COUNTS="" if row is None else json.dumps(row),
                           TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D11_check.ps1"))
                env.pop("TEST_CATALOG_QUERIED", None)
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                    env=env, capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["verdict"], "MANUAL")
                self.assertEqual(result["evidence"], evidence)
                self.assertEqual(bool(result["queried"]), queried)
