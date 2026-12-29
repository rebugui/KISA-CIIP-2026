# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-02
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-02'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

function Get-MssqlActiveLoginNames {
    $inventoryQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT name AS AccountName, COUNT_BIG(*) OVER () AS TotalAccounts
    FROM sys.server_principals
    WHERE type IN ('S','U','G','E','X') AND is_disabled = 0;
"@

    $accounts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = @(Get-CiipMssqlRows $ITEM_ID master $inventoryQuery)
    foreach ($row in $rows) {
        if ("$($row.TotalAccounts)" -cne "$($rows.Count)" -or
            $row.AccountName -isnot [string] -or $row.AccountName -cmatch '^[ ]*$|[\x00-\x1f\x7f]' -or
            -not $accounts.Add($row.AccountName)) {
            throw "Invalid SQL Server account inventory."
        }
    }
    if ($accounts.Count -eq 0) {
        throw "SQL Server account inventory is incomplete."
    }
    return ,$accounts
}

# Parameters
$ITEM_ID = "D-02"
$ITEM_NAME = "데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '불필요한 계정 존재 유무를 점검하여 불필요한 계정 정보(비밀번호)의 유출 시 발생할 수 있는 비인가자의 DB 접근에 대비되어 있는지 확인하기 위함'
$threat = 'DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재할 경우, 비인가자가 불필요한 계정을 이용하여 DB에 접근하여 데이터를 열람, 삭제, 수정할 위험이 존재함'
$criteria_good = '계정 정보를 확인하여 불필요한 계정이 없는 경우'
$criteria_bad = '인가되지 않은 계정, 퇴직자 계정, 테스트 계정 등 불필요한 계정이 존재하는 경우'
$remediation = '계정별 용도를 파악한 후 불필요한 계정 삭제'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 전체 활성 계정 승인 목록을 확인하세요."
$command_result = ""
$commandExecuted = ''

try {
    $accounts = $null
    if (!($env:CIIP_MSSQL_APPROVED_LOGINS -or $env:CIIP_MSSQL_APPROVED_ACCOUNTS)) {
        $accounts = Get-MssqlActiveLoginNames
        $command_result = "- 전체 활성 계정: $($accounts.Count)개`n- 승인 목록: 확인 불가"
        foreach ($name in $accounts) {
            $command_result += "`n- 승인 미확인: $name"
        }
    }
    $policy = Get-CiipMssqlPolicy $ITEM_ID 'APPROVED_LOGINS'
    if ($null -ne $policy) {
        $approved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        if (!@($policy.Lines).Count) { throw "Empty SQL Server approval list." }
        foreach ($line in $policy.Lines) {
            if ($line -cmatch '^[ ]*$|[\x00-\x1f\x7f]') {
                throw "Invalid SQL Server account approval."
            }
            $null = $approved.Add($line)
        }
        if (!$accounts) { $accounts = Get-MssqlActiveLoginNames }
        $folded = [System.Collections.Generic.HashSet[string]]::new($approved, [StringComparer]::OrdinalIgnoreCase)
        $unapproved = @($accounts | Where-Object { -not $folded.Contains($_) }).Count
        $casing = @($accounts | Where-Object { -not $approved.Contains($_) -and $folded.Contains($_) }).Count
        $command_result = "- 전체 활성 계정: $($accounts.Count)개`n- 미승인 계정: ${unapproved}개"
        foreach ($name in $accounts) {
            if (!$folded.Contains($name)) { $command_result += "`n- 승인 목록에 없는 계정: $name" }
            elseif (!$approved.Contains($name)) { $command_result += "`n- 대소문자 대조 필요: $name" }
        }
        if ($unapproved -gt 0) {
            $diagnosis_result = "VULNERABLE"
            $status = "취약"
            $inspection_summary = "카탈로그에서 승인 목록에 없는 활성 계정을 확인했습니다."
        }
        elseif ($casing -gt 0) {
            $inspection_summary = "승인 목록과 대소문자만 다른 계정 ${casing}개가 있습니다. 서버 데이터 정렬을 확인해 대조하세요."
        }
        else {
            $diagnosis_result = "GOOD"
            $status = "양호"
            $inspection_summary = "조회한 활성 계정이 모두 승인 목록에 포함됩니다."
        }
    }
}
catch {
    $inspection_summary = "대상 인스턴스의 전체 계정 조회 결과 또는 승인 목록을 확인할 수 없습니다."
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
