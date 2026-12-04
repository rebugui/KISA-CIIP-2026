# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-05
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 비밀번호재사용에대한제약설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-05'; exit 0 }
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
$ITEM_ID = "D-05"
$ITEM_NAME = "비밀번호재사용에대한제약설정"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '비밀번호 재사용 제약 설정 적용 여부를 점검하여 비밀번호 변경 시 이전 비밀번호 재사용을 제약하여 형식적인 비밀번호 변경을 원천적으로 차단하기 위함'
$threat = '비밀번호 재사용 제약 설정이 적용되어 있지 않을 경우 비밀번호 변경 전 사용했던 비밀번호를 재사용함으로써 비인가자의 계정 비밀번호 추측 공격에 대한 시간을 더 많이 허용하여 비밀번호 유출 위험이 증가함'
$criteria_good = '비밀번호 재사용 제한 설정을 적용한 경우'
$criteria_bad = '비밀번호 재사용 제한 설정을 적용하지 않은 경우'
$remediation = 'PASSWORD _REUSE _TIME, PASSWORD _REUSE _MAX 파라미터 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server의 활성 로그인 정책과 Windows 비밀번호 이력 설정을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server login policy flags"

try {
    $policy = Get-MssqlLoginPolicyCounts
    $command_result = "활성 SQL 로그인 $($policy.Total)개, 비밀번호 정책 검사 비활성 $($policy.PolicyOff)개"
    if ($policy.PolicyOff -gt 0) {
        $diagnosis_result = "VULNERABLE"
        $status = "취약"
        $inspection_summary = "비밀번호 재사용 제한을 적용하는 데 필요한 정책 검사가 꺼진 활성 SQL 로그인이 있습니다."
    }
    else {
        $inspection_summary = "Windows의 유효 비밀번호 이력 기준과 실제 비밀번호 변경 경로를 대조하세요."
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
