import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
POWERSHELL = shutil.which("pwsh")

MOCK_SQL_SERVER = r"""
$env:DBMS_RUNALL_MODE = '1'
$env:COMPUTERNAME = 'fixture'
function Get-Service {
    foreach ($name in ($env:TEST_SERVICES -split ',')) {
        [pscustomobject]@{ Name = $name; Status = 'Running' }
    }
}
function Get-CimInstance {
    param($ClassName, $Filter, $ErrorAction)
    if ($ClassName -eq 'Win32_Service') {
        [pscustomobject]@{ Name = 'MSSQL$AUDIT'; State = 'Running'; ProcessId = 41 }
    } elseif ($ClassName -eq 'Win32_Process' -and $Filter -eq 'ProcessId = 41') {
        [pscustomobject]@{ Name = 'sqlservr.exe'; ProcessId = 41 }
    }
}
function Invoke-CimMethod {
    param($InputObject, $MethodName, $ErrorAction)
    if ($InputObject.ProcessId -ne 41 -or $MethodName -ne 'GetOwnerSid' -or -not $env:TEST_D07_SID) {
        throw 'Process owner unavailable'
    }
    [pscustomobject]@{ Sid = $env:TEST_D07_SID; ReturnValue = 0 }
}
function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    $expectedDatabase = 'master'
    if ($Query -match 'AS ObjectGrants' -and $env:TEST_D18_DATABASE) {
        $expectedDatabase = $env:TEST_D18_DATABASE
    } elseif ($Query -match 'AS ServerSpecs' -and $env:TEST_D26_DATABASE) {
        $expectedDatabase = $env:TEST_D26_DATABASE
    }
    if ($ServerInstance -ne 'fixture\AUDIT' -or $Database -cne $expectedDatabase) { throw 'Unexpected catalog target' }
    if ($Query -match "SERVERPROPERTY\('productversion'\)") {
        [pscustomobject]@{ ProductVersion = '16.0.4325.4'; ProductLevel = 'RTM'; Edition = 'Developer' }
        return
    }
    if ($Query -match 'AS DirectGrants') {
        if ($env:TEST_HASH_MODE -ne 'MANUAL') {
            [pscustomobject]@{ Procedures = 10; DirectGrants = [int]($env:TEST_HASH_MODE -eq 'VULNERABLE') }
        }
        return
    }
    if ($Query -match 'AS ServerSpecs') {
        switch ($env:TEST_HASH_MODE) {
            'GOOD' { [pscustomobject]@{ Total = 2; Enabled = 1; Started = 1; ServerSpecs = 1; DatabaseSpecs = 2; Filtered = 1 } }
            'MANUAL' { [pscustomobject]@{ Total = 0; Enabled = 0; Started = 0; ServerSpecs = 0; DatabaseSpecs = 0; Filtered = 0 } }
            'VULNERABLE' { [pscustomobject]@{ Total = 1; Enabled = 1; Started = 2; ServerSpecs = 0; DatabaseSpecs = 0; Filtered = 0 } }
        }
        return
    }
    if ($Query -match 'AS PublicExecute') {
        $publicExecute = [int]($env:TEST_HASH_MODE -eq 'VULNERABLE')
        $enabled = [int]($env:TEST_HASH_MODE -ne 'GOOD')
        [pscustomobject]@{ Enabled = $enabled; PublicExecute = $publicExecute }
        return
    }
    if ($Query -match 'AS ServerGrants') {
        switch ($env:TEST_HASH_MODE) {
            'GOOD' { [pscustomobject]@{ ServerGrants = 0; DatabaseGrants = 0 } }
            'VULNERABLE' { [pscustomobject]@{ ServerGrants = 1; DatabaseGrants = 2 } }
        }
        return
    }
    if ($Query -match 'AS owner') {
        switch ($env:TEST_HASH_MODE) {
            'MANUAL' { throw 'Catalog visibility requires sysadmin' }
            'VULNERABLE' {
                [pscustomobject]@{ schema_name = 'app'; object_name = 'settings'; owner = 'app_owner' }
            }
        }
        return
    }
    if ($Query -match 'AS ObjectGrants') {
        switch ($env:TEST_HASH_MODE) {
            'GOOD' { [pscustomobject]@{ ObjectGrants = 0; SchemaGrants = 0; DatabaseGrants = 0 } }
            'VULNERABLE' { [pscustomobject]@{ ObjectGrants = 3; SchemaGrants = 2; DatabaseGrants = 1 } }
        }
        return
    }
    if ($Query -match 'AS AuditReaders') {
        switch ($env:TEST_HASH_MODE) {
            'GOOD' {
                [pscustomobject]@{ AuditReaders = 2; ServerControllers = 1; AuditEditors = 1; RoleGrants = 2; EnabledAudits = 1 }
            }
            'VULNERABLE' {
                [pscustomobject]@{ AuditReaders = 2; ServerControllers = 1; AuditEditors = 1; RoleGrants = 5; EnabledAudits = 1 }
            }
        }
        return
    }
    if ($Query -match 'IsIntegratedSecurityOnly') {
        switch ($env:TEST_HASH_MODE) {
            'GOOD' { [pscustomobject]@{ Mode = 1; Disabled = 1; Policy = 1 } }
            'MANUAL' { [pscustomobject]@{ Mode = 0; Disabled = 0; Policy = 1 } }
            'VULNERABLE' { [pscustomobject]@{ Mode = 0; Disabled = 0; Policy = 0 } }
        }
        return
    }
    if ($Query -match 'sid = 0x01') {
        if ($env:TEST_DEFAULT_LOGIN) {
            [pscustomobject]@{ LoginState = $env:TEST_DEFAULT_LOGIN }
        }
        return
    }
    if ($Query -match 'sys.system_objects') {
        [pscustomobject]@{ Total = 3; Broad = $env:TEST_D11_BROAD }
        return
    }
    if ($Query -match 'sys.dm_tcp_listener_states') {
        [pscustomobject]@{ Total = 2; Wildcard = $env:TEST_D10_WILDCARD }
        return
    }
    if ($Query -match 'password_hash') {
        if ($env:TEST_HASH_MODE -eq 'GOOD') {
            [pscustomobject]@{ Total = 2; Strong = 2; Weak = 0 }
        } elseif ($env:TEST_HASH_MODE -eq 'VULNERABLE') {
            [pscustomobject]@{ Total = 2; Strong = 1; Weak = 1 }
        } else {
            [pscustomobject]@{ Total = 2; Strong = 1; Weak = 0 }
        }
        return
    }
    if ($Query -match 'sys.sql_logins') {
        [pscustomobject]@{ Total = 2; PolicyOff = $env:TEST_POLICY_OFF; ExpiryOff = $env:TEST_EXPIRY_OFF }
        return
    }
    if ($Query -match 'TotalGrants') {
        [pscustomobject]@{ AccountName = 'sa'; GrantKind = 'ROLE:sysadmin'; TotalGrants = 2 }
        [pscustomobject]@{ AccountName = 'test_service'; GrantKind = 'SYSTEM:CONTROL SERVER'; TotalGrants = 2 }
        return
    }
    if ($Query -notmatch 'sys.server_principals') { throw 'Unexpected catalog query' }
    $env:TEST_CATALOG_QUERIED = '1'
    [pscustomobject]@{ AccountName = 'test_service'; TotalAccounts = $env:TEST_TOTAL }
    [pscustomobject]@{ AccountName = 'sa'; TotalAccounts = $env:TEST_TOTAL }
}
"""

HARNESS = MOCK_SQL_SERVER + r"""
$record = @(& $env:TEST_CHECK) | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    verdict = $record.final_result
    evidence = $record.command_result
    queried = $env:TEST_CATALOG_QUERIED
} | ConvertTo-Json -Compress
"""


@unittest.skipUnless(POWERSHELL, "PowerShell is needed for SQL Server D-06 checks")
class MssqlD06PowerShellTests(unittest.TestCase):
    def test_catalog_and_usage_determine_verdict(self):
        scenarios = (
            ("MSSQL$AUDIT", "2", "test_service\tNON_INTERACTIVE\nsa\tINDIVIDUAL\n", "GOOD", True),
            ("MSSQL$AUDIT", "2", "test_service\tINDIVIDUAL\n", "MANUAL", True),
            ("MSSQL$AUDIT", "2", "test_service\tSHARED\n", "VULNERABLE", True),
            ("MSSQL$AUDIT", "2", "test_service\tINDIVIDUAL\ntest_service\tSHARED\n", "MANUAL", True),
            ("MSSQL$AUDIT", "2", "TEST_SERVICE\tSHARED\n", "MANUAL", True),
            ("MSSQL$AUDIT", "3", "test_service\tSHARED\n", "MANUAL", True),
            ("MSSQLSERVER,MSSQL$AUDIT", "2", "test_service\tSHARED\n", "MANUAL", False),
            ("SQLBrowser", "2", "test_service\tSHARED\n", "MANUAL", False),
        )
        with tempfile.TemporaryDirectory() as directory:
            usage = Path(directory) / "usage.tsv"
            for services, total, contents, verdict, queried in scenarios:
                with self.subTest(services=services, total=total, contents=contents):
                    usage.write_text(contents, encoding="utf-8")
                    env = dict(os.environ, TEST_SERVICES=services, TEST_TOTAL=total,
                               TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D06_check.ps1"),
                               CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE=str(usage))
                    env.pop("TEST_CATALOG_QUERIED", None)
                    run = subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                        env=env, capture_output=True, text=True, check=True, timeout=20,
                    )
                    result = json.loads(run.stdout.splitlines()[-1])
                    self.assertEqual(result["verdict"], verdict)
                    self.assertEqual(bool(result["queried"]), queried)
                    self.assertNotIn("test_service", result["evidence"])
                    if verdict in {"GOOD", "VULNERABLE"}:
                        self.assertIn("전체 계정 2개", result["evidence"])


    def test_d02_requires_complete_inventory_and_approval(self):
        scenarios = (
            ("MSSQL$AUDIT", "2", "test_service\nsa\n", "GOOD", True, 0),
            ("MSSQL$AUDIT", "2", "sa\n", "VULNERABLE", True, 1),
            ("MSSQL$AUDIT", "2", "sa\nTEST_SERVICE\n", "VULNERABLE", True, 1),
            ("MSSQL$AUDIT", "3", "sa\n", "MANUAL", True, None),
            ("SQLBrowser", "2", "sa\n", "MANUAL", False, None),
            ("MSSQL$AUDIT", "2", None, "MANUAL", False, None),
        )
        with tempfile.TemporaryDirectory() as directory:
            approval = Path(directory) / "approved.txt"
            for services, total, contents, verdict, queried, excess in scenarios:
                with self.subTest(services=services, total=total, contents=contents):
                    if contents is None:
                        approval.unlink(missing_ok=True)
                    else:
                        approval.write_text(contents, encoding="utf-8")
                    env = dict(os.environ, TEST_SERVICES=services, TEST_TOTAL=total,
                               TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D02_check.ps1"),
                               CIIP_MSSQL_APPROVED_ACCOUNTS=str(approval))
                    env.pop("TEST_CATALOG_QUERIED", None)
                    run = subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", HARNESS],
                        env=env, capture_output=True, text=True, check=True, timeout=20,
                    )
                    result = json.loads(run.stdout.splitlines()[-1])
                    self.assertEqual(result["verdict"], verdict)
                    self.assertEqual(bool(result["queried"]), queried)
                    evidence = "" if excess is None else f"전체 활성 계정 2개, 미승인 계정 {excess}개"
                    self.assertEqual(result["evidence"], evidence)

    def test_run_all_reports_account_checks_with_the_other_items(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            platform = root / "08.DBMS/MSSQL"
            platform.mkdir(parents=True)
            source = ROOT / "08.DBMS/MSSQL"
            for name in ("run_all.ps1", *(f"D{number:02}_check.ps1" for number in range(1, 27))):
                shutil.copy2(source / name, platform)
            (root / "lib").mkdir()
            shutil.copy2(ROOT / "lib/result_manager.ps1", root / "lib")
            shutil.copy2(ROOT / "lib/mssql_login_inventory.ps1", root / "lib")
            data = root / "Microsoft SQL Server/MSSQL/Data"
            data.mkdir(parents=True)
            (data / "fixture.mdf").touch()
            explicit_log = root / "explicit [fixture].ldf"
            explicit_log.touch()
            argument_file = root / "arguments.json"
            argument_file.write_text(json.dumps({
                "D-14": [str(explicit_log)], "D-18": ["App DB"], "D-26": ["Audit DB"],
            }), encoding="utf-8")
            usage = root / "usage.tsv"
            approval = root / "grants-approved.txt"
            accounts = root / "accounts-approved.txt"
            env = dict(os.environ, TEST_SERVICES="MSSQL$AUDIT", TEST_TOTAL="2",
                       TEST_CHECK=str(platform / "run_all.ps1"),
                       CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE=str(usage),
                       CIIP_MSSQL_APPROVED_ADMIN_GRANTS=str(approval),
                       CIIP_MSSQL_APPROVED_ACCOUNTS=str(accounts))
            for contents, verdict, status, reviewed, shared in (
                ("test_service\tNON_INTERACTIVE\nsa\tINDIVIDUAL\n", "GOOD", "양호", 2, 0),
                ("test_service\tINDIVIDUAL\n", "MANUAL", "수동진단", 1, 0),
                ("test_service\tSHARED\n", "VULNERABLE", "취약", 1, 1),
            ):
                with self.subTest(verdict=verdict):
                    usage.write_text(contents, encoding="utf-8")
                    policy = {
                        "GOOD": "sa|ROLE:sysadmin\ntest_service|SYSTEM:CONTROL SERVER\n",
                        "MANUAL": "malformed\n",
                        "VULNERABLE": "sa|ROLE:sysadmin\n",
                    }
                    approval.write_text(policy[verdict], encoding="utf-8")
                    if verdict == "MANUAL":
                        accounts.unlink(missing_ok=True)
                    else:
                        accounts.write_text(
                            "sa\ntest_service\n" if verdict == "GOOD" else "sa\n", encoding="utf-8",
                        )

                    subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-Command",
                         MOCK_SQL_SERVER + r"""
function Test-Path {
    param($Path, $LiteralPath, $PathType)
    if ($Path -like 'HK??:*ODBC Data Sources') { return $true }
    Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}
function Get-Item {
    param($Path, $LiteralPath, $ErrorAction)
    if ($Path -like 'HKLM:*ODBC Data Sources') {
        return [pscustomobject]@{ Property = @('System fixture') }
    }
    if ($Path -like 'HKCU:*ODBC Data Sources') {
        return [pscustomobject]@{ Property = @('User fixture') }
    }
    Microsoft.PowerShell.Management\Get-Item @PSBoundParameters
}
function Get-Acl {
    param($LiteralPath, $ErrorAction)
    [pscustomobject]@{ Owner = 'Fixture Owner' }
}
& $env:TEST_CHECK
"""],
                        env={
                            **env,
                            "ProgramFiles": str(root),
                            "CIIP_RUN_ALL_ARGUMENTS": str(argument_file) if verdict == "GOOD" else "",
                            "CIIP_MSSQL_APPROVED_BUILD": {
                                "GOOD": "16.0.4325.4", "MANUAL": "16.0", "VULNERABLE": "16.0.4325.5",
                            }[verdict],
                            "TEST_D18_DATABASE": "App DB" if verdict == "GOOD" else "",
                            "TEST_D26_DATABASE": "Audit DB" if verdict == "GOOD" else "",
                            "TEST_HASH_MODE": verdict,
                            "TEST_D10_WILDCARD": {"GOOD": "0", "MANUAL": "3", "VULNERABLE": "2"}[verdict],
                            "TEST_D11_BROAD": {"GOOD": "1", "MANUAL": "4", "VULNERABLE": "3"}[verdict],
                            "TEST_EXPIRY_OFF": str(int(verdict != "MANUAL")),
                            "TEST_POLICY_OFF": str(int(verdict == "VULNERABLE")),
                            "TEST_DEFAULT_LOGIN": {"GOOD": "DISABLED", "MANUAL": "", "VULNERABLE": "ACTIVE"}[verdict],
                            "TEST_D07_SID": {"GOOD": "S-1-5-20", "MANUAL": "", "VULNERABLE": "S-1-5-18"}[verdict],
                        },
                        capture_output=True, text=True, check=True, timeout=20,
                    )
                    report_path, = (platform / "results").rglob("*.json")
                    report = json.loads(report_path.read_text(encoding="utf-8-sig"))
                    report_path.unlink()
                    self.assertEqual(report["runtime"], "ps1")
                    self.assertEqual(report["total_items"], 26)
                    self.assertEqual(report["error_items"], 0)
                    self.assertEqual(report["not_applicable_items"], 4)
                    expected_counts = {
                        "GOOD": (8, 13, 1),
                        "MANUAL": (0, 22, 0),
                        "VULNERABLE": (0, 11, 11),
                    }
                    self.assertEqual(
                        (report["good_items"], report["manual_items"], report["vulnerable_items"]),
                        expected_counts[verdict],
                    )
                    self.assertEqual(
                        [item["item_id"] for item in report["items"]],
                        [f"D-{number:02}" for number in range(1, 27)],
                    )
                    d01 = report["items"][0]
                    self.assertEqual(d01["final_result"], "GOOD" if verdict == "GOOD" else "MANUAL")
                    self.assertEqual(d01["inspection"]["status"], "양호" if verdict == "GOOD" else "수동진단")
                    self.assertEqual(d01["command_result"], {
                        "GOOD": "기본 SQL 관리자 로그인 비활성",
                        "MANUAL": "",
                        "VULNERABLE": "기본 SQL 관리자 로그인 활성",
                    }[verdict])
                    d02 = report["items"][1]
                    self.assertEqual(d02["final_result"], verdict)
                    self.assertEqual(d02["inspection"]["status"], status)
                    self.assertEqual(d02["command_result"], {
                        "GOOD": "전체 활성 계정 2개, 미승인 계정 0개",
                        "MANUAL": "",
                        "VULNERABLE": "전체 활성 계정 2개, 미승인 계정 1개",
                    }[verdict])
                    d03 = report["items"][2]
                    expiry_off = int(verdict != "MANUAL")
                    policy_off = int(verdict == "VULNERABLE")
                    self.assertEqual(d03["final_result"], "VULNERABLE" if expiry_off else "MANUAL")
                    self.assertEqual(d03["inspection"]["status"], "취약" if expiry_off else "수동진단")
                    self.assertEqual(
                        d03["command_result"], f"활성 SQL 로그인 2개, 정책 검사 비활성 {policy_off}개, 만료 검사 비활성 {expiry_off}개",
                    )
                    d04 = report["items"][3]
                    self.assertEqual(d04["final_result"], verdict)
                    self.assertEqual(d04["inspection"]["status"], status)
                    self.assertEqual(d04["command_result"], {
                        "GOOD": "관리자 권한 2건, 미승인 권한 0건",
                        "MANUAL": "",
                        "VULNERABLE": "관리자 권한 2건, 미승인 권한 1건",
                    }[verdict])
                    d05 = report["items"][4]
                    self.assertEqual(d05["final_result"], "VULNERABLE" if policy_off else "MANUAL")
                    self.assertEqual(d05["inspection"]["status"], "취약" if policy_off else "수동진단")
                    self.assertEqual(
                        d05["command_result"], f"활성 SQL 로그인 2개, 비밀번호 정책 검사 비활성 {policy_off}개",
                    )
                    d06 = report["items"][5]
                    self.assertEqual(d06["final_result"], verdict)
                    self.assertEqual(d06["inspection"]["status"], status)
                    self.assertEqual(
                        d06["command_result"], f"전체 계정 2개, 사용 확인 {reviewed}개, 공유 계정 {shared}개",
                    )
                    d07 = report["items"][6]
                    local_system = int(verdict == "VULNERABLE")
                    unknown = int(verdict == "MANUAL")
                    self.assertEqual(d07["final_result"], "VULNERABLE" if local_system else "MANUAL")
                    self.assertEqual(d07["inspection"]["status"], "취약" if local_system else "수동진단")
                    self.assertEqual(
                        d07["command_result"],
                        f"실행 엔진 1개, 프로세스 계정 확인 {1 - unknown}개, "
                        f"LocalSystem {local_system}개, 추가 확인 {unknown}개",
                    )

                    d08 = report["items"][7]
                    self.assertEqual(d08["final_result"], verdict)
                    self.assertEqual(d08["inspection"]["status"], status)
                    strong = 2 if verdict == "GOOD" else 1
                    weak = int(verdict == "VULNERABLE")
                    self.assertEqual(
                        d08["command_result"],
                        f"활성 SQL 로그인 2개, 버전 2·3 검증값 {strong}개, "
                        f"버전 1 검증값 {weak}개, 확인 필요 {2 - strong - weak}개",
                    )
                    d09 = report["items"][8]
                    self.assertEqual(d09["final_result"], "VULNERABLE" if policy_off else "MANUAL")
                    self.assertEqual(d09["inspection"]["status"], "취약" if policy_off else "수동진단")
                    self.assertEqual(
                        d09["command_result"], f"활성 SQL 로그인 2개, 비밀번호 정책 검사 비활성 {policy_off}개",
                    )
                    d10 = report["items"][9]
                    self.assertEqual(d10["final_result"], "MANUAL")
                    self.assertEqual(d10["inspection"]["status"], "수동진단")
                    self.assertEqual(d10["command_result"], {
                        "GOOD": "활성 T-SQL TCP 리스너 2개, 전체 인터페이스 바인딩 0개",
                        "MANUAL": "",
                        "VULNERABLE": "활성 T-SQL TCP 리스너 2개, 전체 인터페이스 바인딩 2개",
                    }[verdict])
                    d11 = report["items"][10]
                    self.assertEqual(d11["final_result"], "MANUAL")
                    self.assertEqual(d11["inspection"]["status"], "수동진단")
                    self.assertEqual(d11["command_result"], {
                        "GOOD": "master sys 개체에 기록된 SELECT·EXECUTE 직접 부여 3건, public·guest 대상 1건",
                        "MANUAL": "",
                        "VULNERABLE": "master sys 개체에 기록된 SELECT·EXECUTE 직접 부여 3건, public·guest 대상 3건",
                    }[verdict])
                    for number in (12, 15, 19, 22):
                        item = report["items"][number - 1]
                        self.assertEqual(item["final_result"], "N/A")
                        self.assertEqual(item["inspection"]["status"], "N/A")
                        self.assertTrue(item["command_result"])
                    d13 = report["items"][12]
                    self.assertEqual(d13["final_result"], "MANUAL")
                    self.assertEqual(d13["inspection"]["status"], "수동진단")
                    self.assertIn("시스템 DSN 수: 1", d13["command_result"])
                    self.assertIn("사용자 DSN 수: 1", d13["command_result"])
                    d25 = report["items"][24]
                    self.assertEqual(d25["final_result"], verdict)
                    self.assertEqual(d25["inspection"]["status"], status)
                    self.assertIn("SQL Server 버전: 16.0.4325.4", d25["command_result"])
                    d16 = report["items"][15]
                    self.assertEqual(d16["final_result"], verdict)
                    self.assertEqual(d16["inspection"]["status"], status)
                    self.assertIn({
                        "GOOD": "통합 인증 전용=1, 기본 관리자 로그인 비활성=1, 비밀번호 정책 적용=1",
                        "MANUAL": "통합 인증 전용=0, 기본 관리자 로그인 비활성=0, 비밀번호 정책 적용=1",
                        "VULNERABLE": "통합 인증 전용=0, 기본 관리자 로그인 비활성=0, 비밀번호 정책 적용=0",
                    }[verdict], d16["command_result"])
                    d17 = report["items"][16]
                    self.assertEqual(d17["final_result"], "MANUAL")
                    self.assertEqual(d17["inspection"]["status"], "수동진단")
                    expected_audit_evidence = (
                        "VIEW SERVER SECURITY AUDIT 2건, CONTROL SERVER 1건, "
                        "ALTER ANY SERVER AUDIT 1건 (서버 역할에 부여 2건 포함), 활성 감사 1개"
                    )
                    self.assertEqual(
                        d17["command_result"], expected_audit_evidence if verdict == "GOOD" else "",
                    )
                    d18 = report["items"][17]
                    self.assertEqual(d18["final_result"], "MANUAL")
                    self.assertEqual(d18["inspection"]["status"], "수동진단")
                    self.assertEqual(d18["command_result"], {
                        "GOOD": "public 직접 부여 사용자 개체·열 0건, 스키마 0건, 데이터베이스(CONNECT 제외) 0건",
                        "MANUAL": "",
                        "VULNERABLE": "public 직접 부여 사용자 개체·열 3건, 스키마 2건, 데이터베이스(CONNECT 제외) 1건",
                    }[verdict])

                    d20 = report["items"][19]
                    self.assertEqual(d20["final_result"], "MANUAL")
                    self.assertEqual(d20["inspection"]["status"], "수동진단")
                    self.assertEqual(d20["command_result"], {
                        "GOOD": "비-dbo 소유자 객체 수: 0",
                        "MANUAL": "",
                        "VULNERABLE": "비-dbo 소유자 객체 수: 1\n  - app.settings: 소유자=app_owner",
                    }[verdict])

                    d21 = report["items"][20]
                    self.assertEqual(d21["final_result"], "MANUAL")
                    self.assertEqual(d21["inspection"]["status"], "수동진단")
                    self.assertEqual(d21["command_result"], {
                        "GOOD": "역할 외 직접 WITH GRANT OPTION 부여 건수: 서버 0건, 선택한 데이터베이스 0건",
                        "MANUAL": "",
                        "VULNERABLE": "역할 외 직접 WITH GRANT OPTION 부여 건수: 서버 1건, 선택한 데이터베이스 2건",
                    }[verdict])

                    d23 = report["items"][22]
                    self.assertEqual(d23["final_result"], verdict)
                    self.assertEqual(d23["inspection"]["status"], status)
                    self.assertEqual(d23["command_result"], {
                        "GOOD": "xp_cmdshell 실행 설정=0, public 직접 실행 권한=0",
                        "MANUAL": "xp_cmdshell 실행 설정=1, public 직접 실행 권한=0",
                        "VULNERABLE": "xp_cmdshell 실행 설정=1, public 직접 실행 권한=1",
                    }[verdict])

                    for number in (14, 24, 26):
                        item = report["items"][number - 1]
                        self.assertEqual(item["final_result"], "MANUAL")
                        self.assertEqual(item["inspection"]["status"], "수동진단")
                    if verdict == "GOOD":
                        self.assertIn("(App DB)", report["items"][17]["inspection"]["summary"])
                        self.assertIn("(Audit DB)", report["items"][25]["inspection"]["summary"])
                    filename = explicit_log.name if verdict == "GOOD" else "fixture.mdf"
                    self.assertIn(f"{filename}: 소유자=Fixture Owner", report["items"][13]["command_result"])
                    self.assertEqual(report["items"][23]["command_result"], {
                        "GOOD": "master 레지스트리 관련 확장 저장 프로시저 10개, guest·public 직접 실행 권한 0건",
                        "MANUAL": "",
                        "VULNERABLE": "master 레지스트리 관련 확장 저장 프로시저 10개, guest·public 직접 실행 권한 1건",
                    }[verdict])
                    self.assertEqual(report["items"][25]["command_result"], {
                        "GOOD": "SQL Server Audit 구성 2개, 활성화 1개, 실행 중 1개, 실행 대상에 연결된 활성 서버 감사 사양 1개, 선택한 DB의 활성 감사 사양 2개, 실행 중 필터 적용 감사 1개",
                        "MANUAL": "SQL Server Audit 구성 0개, 활성화 0개, 실행 중 0개, 실행 대상에 연결된 활성 서버 감사 사양 0개, 선택한 DB의 활성 감사 사양 0개, 실행 중 필터 적용 감사 0개",
                        "VULNERABLE": "",
                    }[verdict])

    def test_d18_uses_requested_database_only_with_one_running_engine(self):
        harness = MOCK_SQL_SERVER + r"""
$env:TEST_D18_TARGET = $null
function Invoke-Sqlcmd {
    param($ServerInstance, $Database, $Query, $ErrorAction)
    $env:TEST_D18_TARGET = "$ServerInstance|$Database"
    [pscustomobject]@{ ObjectGrants = 1; SchemaGrants = 0; DatabaseGrants = 0 }
}
$record = @(& $env:TEST_CHECK 'Fixture App DB') | Where-Object {
    $_ -is [string] -and $_.TrimStart().StartsWith('{')
} | ConvertFrom-Json
[pscustomobject]@{
    item = $record
    target = $env:TEST_D18_TARGET
} | ConvertTo-Json -Depth 10 -Compress
"""
        for services, expected_target in (
            ("MSSQL$AUDIT", r"fixture\AUDIT|Fixture App DB"),
            ("MSSQLSERVER", "fixture|Fixture App DB"),
            ("MSSQLSERVER,MSSQL$AUDIT", None),
            ("SQLBrowser", None),
        ):
            with self.subTest(services=services):
                run = subprocess.run(
                    [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", harness],
                    env=dict(os.environ, TEST_SERVICES=services,
                             TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D18_check.ps1")),
                    capture_output=True, text=True, check=True, timeout=20,
                )
                result = json.loads(run.stdout.splitlines()[-1])
                self.assertEqual(result["target"], expected_target)
                item = result["item"]
                self.assertEqual(item["final_result"], "MANUAL")
                self.assertEqual(item["inspection"]["status"], "수동진단")
                if expected_target is None:
                    self.assertEqual(item["command_result"], "")
                else:
                    self.assertIn("Fixture App DB", item["inspection"]["summary"])
                    self.assertIn("사용자 개체·열 1건", item["command_result"])

    def test_d14_reports_explicit_log_parent_acl_and_missing_path(self):
        harness = MOCK_SQL_SERVER + r"""
function Get-Acl {
    param($LiteralPath, $ErrorAction)
    [pscustomobject]@{
        Owner = 'Fixture Owner'
        Access = @([pscustomobject]@{
            IdentityReference = 'Fixture Group'; AccessControlType = 'Allow'
            FileSystemRights = 'Modify'; IsInherited = $true
        })
    }
}
@(& $env:TEST_CHECK $env:TEST_SQL_LOG $env:TEST_SQL_LOG $env:TEST_MISSING_PATH) |
    Where-Object { $_ -is [string] -and $_.TrimStart().StartsWith('{') }
"""
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory) / "Custom Logs"
            parent.mkdir()
            log = parent / "data[1].ldf"
            log.touch()
            missing = parent / "missing.ndf"
            run = subprocess.run(
                [POWERSHELL, "-NoLogo", "-NoProfile", "-Command", harness],
                env=dict(os.environ, TEST_CHECK=str(ROOT / "08.DBMS/MSSQL/D14_check.ps1"),
                         TEST_SQL_LOG=str(log), TEST_MISSING_PATH=str(missing)),
                capture_output=True, text=True, check=True, timeout=20,
            )
            item = json.loads(run.stdout[run.stdout.index("{"):])
            self.assertEqual(item["final_result"], "MANUAL")
            evidence = item["command_result"]
            self.assertEqual(evidence.count(f"{log}: 소유자=Fixture Owner"), 1)
            self.assertIn(f"{parent}: 소유자=Fixture Owner", evidence)
            self.assertIn("Fixture Group: Allow, Modify, 상속=True", evidence)
            self.assertIn(f"경로 확인 실패: {missing}", evidence)

    def test_run_all_rejects_invalid_argument_files_before_creating_report(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            platform = root / "08.DBMS/MSSQL"
            platform.mkdir(parents=True)
            runner = platform / "run_all.ps1"
            shutil.copy2(ROOT / "08.DBMS/MSSQL/run_all.ps1", runner)
            (root / "lib").mkdir()
            shutil.copy2(ROOT / "lib/result_manager.ps1", root / "lib")
            arguments = root / "arguments.json"
            for payload in ("[]", '{"D-99":[]}', '{"D-14":"file"}', '{"D-14":[3]}', '{"D-14":[null]}'):
                with self.subTest(payload=payload):
                    arguments.write_text(payload, encoding="utf-8")
                    run = subprocess.run(
                        [POWERSHELL, "-NoLogo", "-NoProfile", "-File", str(runner)],
                        env=dict(os.environ, CIIP_RUN_ALL_ARGUMENTS=str(arguments)),
                        capture_output=True, text=True, timeout=20,
                    )
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("CIIP_RUN_ALL_ARGUMENTS", run.stderr)
                    self.assertFalse((platform / "results").exists())
