# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-18
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param(
    [string]$Database = $env:CIIP_MSSQL_DATABASE,
    [switch]$PrintEvidenceSql
)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-18'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport $Database

# Parameters
$ITEM_ID = "D-18"
$ITEM_NAME = "응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
$SEVERITY = "상"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함'
$threat = '응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함'
$criteria_good = 'DBA 계정의 Role이 Public으로 설정되지 않은 경우'
$criteria_bad = 'DBA 계정의 Role이 Public으로 설정된 경우'
$remediation = 'DBA 계정의 Role 설정에서 Public 그룹 권한 취소'

if ([string]::IsNullOrWhiteSpace($Database)) { $Database = 'master' }
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = ""

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT
        COUNT(CASE WHEN permission.class = 1 AND object.is_ms_shipped = 0 THEN 1 END) AS ObjectGrants,
        COUNT(CASE WHEN permission.class = 3 THEN 1 END) AS SchemaGrants,
        COUNT(CASE WHEN permission.class = 0 AND permission.permission_name <> 'CONNECT' THEN 1 END) AS DatabaseGrants
    FROM sys.database_permissions AS permission
    LEFT JOIN sys.objects AS object ON permission.class = 1 AND object.object_id = permission.major_id
    WHERE permission.class IN (0,1,3) AND permission.state IN ('G','W')
        AND permission.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public');
"@

try {
    $inspection_summary = "선택한 데이터베이스에서 public의 개체 권한을 조회할 수 없습니다."
    $rows = @(Get-CiipMssqlRows $ITEM_ID $database $query)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $counts = @($row.ObjectGrants, $row.SchemaGrants, $row.DatabaseGrants)
        if (@($counts | Where-Object { "$_" -notmatch '\A[0-9]{1,9}\z' }).Count -eq 0) {
            $command_result = @(
                "- 대상 DB: $($database -replace '[\p{Cc}\p{Zl}\p{Zp}]',' ')"
                "- public 직접 부여 사용자 개체·열: $($row.ObjectGrants)건"
                "- public 직접 부여 스키마: $($row.SchemaGrants)건"
                "- public 직접 부여 데이터베이스(CONNECT 제외): $($row.DatabaseGrants)건"
            ) -join "`n"
            $inspection_summary = "선택한 데이터베이스($database)의 public 권한을 기관 승인 목록과 대조하세요. 다른 데이터베이스는 이름을 첫 번째 인수로 전달해 각각 조회하세요."
        }
    }
}
catch { }

Save-CiipMssqlResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status "수동진단" `
    -FinalResult "MANUAL" `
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
Write-Host "진단 완료: $ITEM_ID (MANUAL)"

exit 0
