# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : DB 사용자 계정을 개별적으로 부여하여 사용
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-06'; exit 0 }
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
$ITEM_ID = "D-06"
$ITEM_NAME = "DB 사용자 계정을 개별적으로 부여하여 사용"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '사용자별 별도 DBMS 계정을 사용하여 DB에 접근하는지 점검하여 DB 계정 공유 사용으로 발생할 수 있는 로그 감사 추적 문제를 대비하고자함'
$threat = 'DB 계정을 공유하여 사용할 경우 비인가자의 DB 접근 발생 시 계정 공유 사용으로 인해 로그 감사 추적의 어려움이 발생할 위험이 존재함'
$criteria_good = '사용자별 계정을 사용하고 있는 경우'
$criteria_bad = '공용 계정을 사용하고 있는 경우'
$remediation = '사용자별 계정 생성 및 권한 부여'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 전체 계정의 사용 유형 증적을 확인하세요."
$command_result = ""
$commandExecuted = ''

try {
    $accounts = $null
    if (!($env:CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE)) {
        $accounts = Get-MssqlActiveLoginNames
        $command_result = "- 활성 계정: $($accounts.Count)개`n- 사용 유형 자료: 확인 불가"
        foreach ($name in $accounts) { $command_result += "`n- 사용 구분 미제출: $name" }
    }
    $policy = Get-CiipMssqlPolicy $ITEM_ID 'ACCOUNT_USAGE_EVIDENCE'
    if ($null -ne $policy) {
        if (!$accounts) { $accounts = Get-MssqlActiveLoginNames }
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $duplicates = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $details = [System.Collections.Generic.List[string]]::new()
        $reviewed = $shared = 0
        foreach ($line in $policy.Lines) {
            $fields = $line.Split([char]9)
            if ($fields.Count -eq 2 -and $seen.Contains($fields[0])) {
                if ($duplicates.Add($fields[0])) {
                    if (!$command_result) { $command_result = '- 사용 유형 자료: 계정 중복' }
                    $command_result += "`n- 사용 유형 중복 계정: $($fields[0])"
                }
                continue
            }
            if ($fields.Count -ne 2 -or -not $accounts.Contains($fields[0]) -or
                -not $seen.Add($fields[0]) -or
                $fields[1] -cnotmatch '\A(?:INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN)\z') {
                throw "Invalid SQL Server account usage evidence."
            }
            if ($fields[1] -cne 'UNKNOWN') { $reviewed++ }
            if ($fields[1] -ceq 'SHARED') {
                $shared++
                $details.Add("- 공유 계정: $($fields[0])")
            }
            elseif ($fields[1] -ceq 'UNKNOWN') { $details.Add("- 사용 구분 확인 필요: $($fields[0])") }
        }
        if ($duplicates.Count) { throw "Invalid SQL Server account usage evidence." }
        $command_result = "- 활성 계정: $($accounts.Count)개`n- 사용 확인: ${reviewed}개`n- 공유 계정: ${shared}개"
        foreach ($name in $accounts) {
            if (!$seen.Contains($name)) { $details.Add("- 사용 구분 미제출: $name") }
        }
        if ($details.Count) { $command_result += "`n" + ($details -join "`n") }
        if ($shared -gt 0) {
            $diagnosis_result = "VULNERABLE"
            $status = "취약"
            $inspection_summary = "사용 증적에서 공유 계정이 확인됐습니다."
        }
        elseif ($reviewed -eq $accounts.Count) {
            $diagnosis_result = "GOOD"
            $status = "양호"
            $inspection_summary = "조회한 전체 계정의 개별 사용 또는 비대화형 사용을 확인했습니다."
        }
        else {
            $inspection_summary = "사용 유형이 확인되지 않은 계정의 로그인 이력과 승인 내역을 확인하세요."
        }
    }
}
catch {
    $inspection_summary = "대상 인스턴스의 전체 계정 조회 결과 또는 사용 증적을 확인할 수 없습니다."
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
