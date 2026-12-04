# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-20
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 하
# @Title       : 인가되지않은Object Owner의제한
# @Description : 인가되지않은Object Owner의제한 관리를 통한 DBMS 보안 강화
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
$ITEM_ID = "D-20"
$ITEM_NAME = "인가되지않은Object Owner의제한"
$SEVERITY = "하"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = 'Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함'
$threat = 'Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함'
$criteria_good = 'ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우'
$criteria_bad = 'ObjectOwner가 일반 사용자에게도 존재하는 경우'
$remediation = 'Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정'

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
$ownerQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') <> 1 OR IS_SRVROLEMEMBER('sysadmin') IS NULL
    THROW 50001, 'Catalog visibility requires sysadmin', 1;
SELECT
    s.name AS schema_name,
    o.name AS object_name,
    o.type_desc,
    USER_NAME(COALESCE(o.principal_id, s.principal_id)) AS owner
FROM sys.objects AS o
JOIN sys.schemas AS s ON s.schema_id = o.schema_id
WHERE o.is_ms_shipped = 0
  AND USER_NAME(COALESCE(o.principal_id, s.principal_id)) NOT IN ('dbo', 'sys', 'INFORMATION_SCHEMA')
ORDER BY schema_name, object_name;
"@
$commandExecuted = "read-only SQL Server object ownership inventory"
$inspection_summary = "선택한 데이터베이스($Database)의 개체 소유자를 조회할 수 없습니다."
try {
    $owners = @(Invoke-Sqlcmd -ServerInstance $serverName -Database $Database -Query $ownerQuery -ErrorAction Stop)
    $resultDetails = @("비-dbo 소유자 객체 수: $($owners.Count)")
    foreach ($owner in $owners) {
        $resultDetails += "  - $($owner.schema_name).$($owner.object_name): 소유자=$($owner.owner)"
    }
    $command_result = $resultDetails -join "`n"
    $inspection_summary = "선택한 데이터베이스($Database)의 개체 및 스키마 실효 소유자를 승인 목록과 대조하세요."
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
