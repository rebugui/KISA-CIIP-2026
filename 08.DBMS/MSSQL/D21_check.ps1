# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 인가되지 않은 GRANT OPTION 사용 제한
# @Description : GRANT OPTION 권한이 불필요한 계정에 부여되지 않았는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param(
    [string]$Database = $env:CIIP_MSSQL_DATABASE
)

if ([string]::IsNullOrWhiteSpace($Database)) {
    $Database = "master"
}

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-21"
$ITEM_NAME = "인가되지 않은 GRANT OPTION 사용 제한"
$SEVERITY = "중"
$CATEGORY = "3.옵션관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = 'GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함'
$threat = '일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함'
$criteria_good = 'WITH GRANT OPTION이 ROLE에 의하여 설정된 경우'
$criteria_bad = 'WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우'
$remediation = 'WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경'

# 변수 초기화
$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = ""
$command_result = ""
$commandExecuted = ""

# SQL Server 모듈 로드
try {
    Import-Module SqlServer -ErrorAction SilentlyContinue
}
catch {
    # SqlServer 모듈이 없으면 sqlcmd 사용
}

# SQL Server 서비스 확인
$engineServices = @()
try {
    $engineServices = @(Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2)
}
catch { }

if ($engineServices.Count -ne 1 -or -not $env:COMPUTERNAME) {
    $diagnosis_result = "MANUAL"
    $status = "수동진단"
    $inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
    $command_result = "SQL Server 엔진 서비스 확인 필요"
    $commandExecuted = "Get-Service (SQL Server Database Engine)"

    Save-DualResult -ItemId $ITEM_ID `
        -ItemName $ITEM_NAME `
        -Status $status `
        -FinalResult $diagnosis_result `
        -InspectionSummary $inspection_summary `
        -CommandResult $command_result `
        -CommandExecuted $commandExecuted `
        -GuidelinePurpose $purpose `
        -GuidelineThreat $threat `
        -GuidelineCriteriaGood $criteria_good `
        -GuidelineCriteriaBad $criteria_bad `
        -GuidelineRemediation $remediation `
        -ScriptDir $SCRIPT_DIR

    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($diagnosis_result)"
    exit 0
}

# SQL Server 연결
$serverName = $env:COMPUTERNAME
if ($engineServices[0].Name -like 'MSSQL$*') {
    $serverName += '\' + $engineServices[0].Name.Substring(6)
}
$grantQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT
        (SELECT COUNT(*) FROM sys.server_permissions AS permission
         JOIN sys.server_principals AS grantee ON grantee.principal_id = permission.grantee_principal_id
         WHERE permission.state = 'W' AND grantee.type <> 'R') AS ServerGrants,
        (SELECT COUNT(*) FROM sys.database_permissions AS permission
         JOIN sys.database_principals AS grantee ON grantee.principal_id = permission.grantee_principal_id
         WHERE permission.state = 'W' AND grantee.type <> 'R') AS DatabaseGrants;
"@

$commandExecuted = "read-only SQL Server server and selected database delegation grants"
$inspection_summary = "SQL Server의 서버 및 선택한 데이터베이스($Database) 권한 위임 설정을 조회할 수 없습니다."
try {
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database $Database -Query $grantQuery -ErrorAction Stop)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $counts = "$($row.ServerGrants):$($row.DatabaseGrants)"
        if ($counts -match '\A[0-9]{1,9}:[0-9]{1,9}\z') {
            $command_result = "역할 외 직접 WITH GRANT OPTION 부여 건수: 서버 $($row.ServerGrants)건, 선택한 데이터베이스 $($row.DatabaseGrants)건"
            $inspection_summary = "서버와 선택한 데이터베이스($Database)의 직접 부여를 기관 승인 목록과 대조하세요. 다른 데이터베이스는 -Database 또는 CIIP_MSSQL_DATABASE로 지정하세요."
        }
    }
}
catch { }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $diagnosis_result `
    -InspectionSummary $inspection_summary `
    -CommandResult $command_result `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($diagnosis_result)"

exit 0
