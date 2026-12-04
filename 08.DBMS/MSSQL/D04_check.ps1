# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 데이터베이스관리자권한을꼭필요한계정및그룹에대해서만허용
# @Description : 관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-04"
$ITEM_NAME = "데이터베이스관리자권한을꼭필요한계정및그룹에대해서만허용"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함'
$threat = '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함'
$criteria_good = '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우'
$criteria_bad = '관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우'
$remediation = '관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 관리자 권한 승인 목록을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server administrator grant inventory"

$inventoryQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1 BEGIN
    WITH seeds AS (
        SELECT m.member_principal_id AS id, CAST(CONCAT('ROLE:', r.name) AS nvarchar(160)) AS kind
        FROM sys.server_role_members m
        JOIN sys.server_principals r ON r.principal_id = m.role_principal_id
        WHERE r.type = 'R' AND r.is_fixed_role = 1
          AND r.name IN ('sysadmin','securityadmin','serveradmin','setupadmin',
                         'processadmin','diskadmin','dbcreator','bulkadmin')
        UNION
        SELECT grantee_principal_id, CAST('SYSTEM:CONTROL SERVER' AS nvarchar(160))
        FROM sys.server_permissions
        WHERE class = 100 AND permission_name = 'CONTROL SERVER' AND state IN ('G','W')
    ), members AS (
        SELECT id, kind FROM seeds
        UNION ALL
        SELECT m.member_principal_id, parent.kind FROM sys.server_role_members m
        JOIN members parent ON parent.id = m.role_principal_id
    ), grants AS (
        SELECT DISTINCT p.name, m.kind FROM members m
        JOIN sys.server_principals p ON p.principal_id = m.id
    )
    SELECT name AS AccountName, kind AS GrantKind, COUNT_BIG(*) OVER () AS TotalGrants FROM grants;
END;
"@

try {
    $approvalPath = $env:CIIP_MSSQL_APPROVED_ADMIN_GRANTS
    $services = @(Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2)
    if ($services.Count -eq 1 -and $env:COMPUTERNAME -and
        $approvalPath -and (Test-Path -LiteralPath $approvalPath -PathType Leaf)) {
        $serverName = $env:COMPUTERNAME
        if ($services[0].Name -like 'MSSQL$*') {
            $serverName += '\' + $services[0].Name.Substring(6)
        }
        Import-Module SqlServer -ErrorAction SilentlyContinue
        $approved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $kindPattern = 'ROLE:(?:sysadmin|securityadmin|serveradmin|setupadmin|processadmin|diskadmin|dbcreator|bulkadmin)|SYSTEM:CONTROL SERVER'
        foreach ($line in (Get-Content -LiteralPath $approvalPath -Encoding UTF8 -ErrorAction Stop)) {
            if ($line -cnotmatch "\A[^|\x00-\x1f\x7f]+\|(?:$kindPattern)\z") {
                throw "Invalid SQL Server administrator approval."
            }
            $null = $approved.Add($line)
        }
        $grants = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $inventoryQuery -ErrorAction Stop)
        $unapproved = 0
        foreach ($row in $rows) {
            $key = "$($row.AccountName)|$($row.GrantKind)"
            if ("$($row.TotalGrants)" -cne "$($rows.Count)" -or
                $key -cnotmatch "\A[^|\x00-\x1f\x7f]+\|(?:$kindPattern)\z" -or
                -not $grants.Add($key)) {
                throw "Invalid SQL Server administrator grant inventory."
            }
            if (-not $approved.Contains($key)) { $unapproved++ }
        }
        if ($grants.Count -eq 0) {
            throw "SQL Server administrator grant inventory is incomplete."
        }
        $command_result = "관리자 권한 $($grants.Count)건, 미승인 권한 ${unapproved}건"
        if ($unapproved -gt 0) {
            $diagnosis_result = "VULNERABLE"
            $status = "취약"
            $inspection_summary = "카탈로그에서 승인 목록에 없는 관리자 권한을 확인했습니다."
        }
        else {
            $diagnosis_result = "GOOD"
            $status = "양호"
            $inspection_summary = "조회한 관리자 권한이 모두 승인 목록에 포함됩니다."
        }
    }
}
catch {
    $inspection_summary = "대상 인스턴스의 관리자 권한 조회 결과 또는 승인 목록을 확인할 수 없습니다."
}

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
