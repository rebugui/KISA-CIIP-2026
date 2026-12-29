# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용
# @Description : 관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-04'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-04"
$ITEM_NAME = "데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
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
$commandExecuted = ''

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
    $rows = $null
    if (!$env:CIIP_MSSQL_APPROVED_ADMIN_GRANTS) {
        $rows = @(Get-CiipMssqlRows $ITEM_ID master $inventoryQuery)
        $complete = @($rows | Where-Object { "$($_.TotalGrants)" -cne "$($rows.Count)" -or !$_.AccountName -or !$_.GrantKind }).Count -eq 0
        if ($complete -and $rows.Count) {
            $command_result = "- 관리자 권한: $($rows.Count)건`n- 승인 목록: 확인 불가"
            foreach ($row in $rows) {
                $name = "$($row.AccountName)|$($row.GrantKind)" -replace '[\p{Cc}\p{Zl}\p{Zp}]',' '
                $command_result += "`n- 승인 미확인: $name"
            }
        }
    }
    $policy = Get-CiipMssqlPolicy $ITEM_ID 'APPROVED_ADMIN_GRANTS'
    if ($null -ne $policy) {
        $approved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $kindPattern = 'ROLE:(?:sysadmin|securityadmin|serveradmin|setupadmin|processadmin|diskadmin|dbcreator|bulkadmin)|SYSTEM:CONTROL SERVER'
        if (!@($policy.Lines).Count) { throw "Empty SQL Server approval list." }
        foreach ($line in $policy.Lines) {
            if ($line -cnotmatch "\A[^|\x00-\x1f\x7f]+\|(?:$kindPattern)\z") {
                throw "Invalid SQL Server administrator approval."
            }
            $null = $approved.Add($line)
        }
        $grants = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if (!$rows) { $rows = @(Get-CiipMssqlRows $ITEM_ID master $inventoryQuery) }
        $folded = [System.Collections.Generic.HashSet[string]]::new($approved, [StringComparer]::OrdinalIgnoreCase)
        $unapproved = 0
        $review = 0
        $details = [System.Text.StringBuilder]::new()
        foreach ($row in $rows) {
            $key = "$($row.AccountName)|$($row.GrantKind)"
            if ("$($row.TotalGrants)" -cne "$($rows.Count)" -or
                $key -cnotmatch "\A[^|\x00-\x1f\x7f]+\|(?:$kindPattern)\z" -or
                -not $grants.Add($key)) {
                throw "Invalid SQL Server administrator grant inventory."
            }
            if ($approved.Contains($key)) { $state = '승인' }
            elseif ($folded.Contains($key)) {
                $state = '대소문자 대조 필요'
                $review++
            }
            elseif ("$($row.GrantKind)" -cmatch '\AROLE:(?:serveradmin|setupadmin|processadmin|diskadmin|dbcreator|bulkadmin)\z') {
                $state = '추가 검토 고정 서버 역할'
                $review++
            }
            else {
                $state = '승인 목록 불일치'
                $unapproved++
            }
            $null = $details.Append("`n- ${state}: $key")
        }
        if ($grants.Count -eq 0) {
            throw "SQL Server administrator grant inventory is incomplete."
        }
        $command_result = "- 관리자 권한: $($grants.Count)건`n- 미승인 권한: ${unapproved}건"
        $command_result += $details.ToString()
        if ($unapproved -gt 0) {
            $diagnosis_result = "VULNERABLE"
            $status = "취약"
            $inspection_summary = "카탈로그에서 승인 목록에 없는 관리자 권한을 확인했습니다."
        }
        elseif ($review -gt 0) {
            $inspection_summary = "승인 목록과 대소문자만 다르거나 sysadmin 이외의 고정 서버 역할 ${review}건을 확인하세요."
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
