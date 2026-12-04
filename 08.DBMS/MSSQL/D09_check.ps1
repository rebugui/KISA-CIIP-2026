# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-09
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 일정횟수의로그인실패시이에대한잠금정책설정
# @Description : 보안 감사 로그 기록 및 관리를 통한 추적성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-09'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Initialize-CiipMssqlReport 'master'

function Get-MssqlLoginPolicyCounts {
    $policyQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT COUNT_BIG(*) AS Total,
           COUNT_BIG(CASE WHEN is_policy_checked = 0 THEN 1 END) AS PolicyOff,
           COUNT_BIG(CASE WHEN is_expiration_checked = 0 THEN 1 END) AS ExpiryOff
    FROM sys.sql_logins WHERE is_disabled = 0;
"@

    $rows = @(Get-CiipMssqlRows $ITEM_ID master $policyQuery)
    if ($rows.Count -ne 1) {
        throw "SQL Server login policy inventory is incomplete."
    }
    $row = $rows[0]
    $counts = @($row.Total, $row.PolicyOff)
    if (@($counts | Where-Object { "$_" -cnotmatch '\A[0-9]{1,9}\z' }).Count -gt 0) {
        throw "Invalid SQL Server login policy counts."
    }
    $total, $policyOff = $counts | ForEach-Object { [int]$_ }
    if ($policyOff -gt $total) {
        throw "Inconsistent SQL Server login policy counts."
    }
    return @{ Total = $total; PolicyOff = $policyOff }
}

# Parameters
$ITEM_ID = "D-09"
$ITEM_NAME = "일정횟수의로그인실패시이에대한잠금정책설정"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함'
$threat = '일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함'
$criteria_good = '로그인 시도 횟수를 제한하는 값을 설정한 경우'
$criteria_bad = '로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우'
$remediation = '로그인 시도 횟수 제한 값 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server의 활성 로그인 정책과 Windows 계정 잠금 기준을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server login policy flags"

try {
    $policy = Get-MssqlLoginPolicyCounts
    $command_result = "활성 SQL 로그인 $($policy.Total)개, 비밀번호 정책 검사 비활성 $($policy.PolicyOff)개"
    if ($policy.PolicyOff -gt 0) {
        $diagnosis_result = "VULNERABLE"
        $status = "취약"
        $inspection_summary = "SQL Server 비밀번호 정책 검사를 적용하지 않는 활성 SQL 로그인이 있습니다."
    }
    else {
        $inspection_summary = "Windows의 유효 계정 잠금 기준과 실제 실패 횟수에 따른 잠금 동작을 확인하세요."
    }
}
catch {
    $inspection_summary = "대상 인스턴스의 전체 활성 SQL 로그인 정책을 확인할 수 없습니다."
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
