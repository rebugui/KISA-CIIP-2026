# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 인가되지 않은 GRANTOPTION 사용 제한
# @Description : GRANT OPTION 권한이 불필요한 계정에 부여되지 않았는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param(
    [string]$Database = $env:CIIP_MSSQL_DATABASE,
    [switch]$PrintEvidenceSql
)

if ([string]::IsNullOrWhiteSpace($Database)) {
    $Database = "master"
}

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-21'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport $Database

# Parameters
$ITEM_ID = "D-21"
$ITEM_NAME = "인가되지 않은 GRANTOPTION 사용 제한"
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

$inspection_summary = "SQL Server의 서버 및 선택한 데이터베이스($Database) 권한 위임 설정을 조회할 수 없습니다."
try {
    $rows = @(Get-CiipMssqlRows $ITEM_ID $Database $grantQuery)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $counts = "$($row.ServerGrants):$($row.DatabaseGrants)"
        if ($counts -match '\A[0-9]{1,9}:[0-9]{1,9}\z') {
            $command_result = "- 역할 외 직접 WITH GRANT OPTION 부여(서버): $($row.ServerGrants)건`n- 역할 외 직접 WITH GRANT OPTION 부여(선택한 데이터베이스): $($row.DatabaseGrants)건"
            $inspection_summary = "서버와 선택한 데이터베이스($Database)에 역할 외 주체로 직접 부여한 WITH GRANT OPTION이 없습니다. 다른 데이터베이스는 -Database 또는 CIIP_MSSQL_DATABASE로 지정하세요."
            if ([int]$row.ServerGrants + [int]$row.DatabaseGrants -gt 0) {
                $diagnosis_result = 'VULNERABLE'
                $status = '취약'
                $inspection_summary = "역할이 아닌 주체에 직접 부여한 WITH GRANT OPTION이 있습니다."
            }
        }
    }
}
catch { }

Save-CiipMssqlResult -ItemId $ITEM_ID `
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
