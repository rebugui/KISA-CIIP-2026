# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 비밀번호 사용기간 및 복잡도를 기관의 정책에 맞도록 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-03'; exit 0 }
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
    $counts = @($row.Total, $row.PolicyOff, $row.ExpiryOff)
    if (@($counts | Where-Object { "$_" -cnotmatch '\A[0-9]{1,9}\z' }).Count -gt 0) {
        throw "Invalid SQL Server login policy counts."
    }
    $total, $policyOff, $expiryOff = $counts | ForEach-Object { [int]$_ }
    if ($policyOff -gt $total -or $expiryOff -gt $total) {
        throw "Inconsistent SQL Server login policy counts."
    }
    return @{ Total = $total; PolicyOff = $policyOff; ExpiryOff = $expiryOff }
}

# Parameters
$ITEM_ID = "D-03"
$ITEM_NAME = "비밀번호 사용기간 및 복잡도를 기관의 정책에 맞도록 설정"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '비밀번호 사용 기간 및 복잡 도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함'
$threat = '비밀번호 사용 기간 및 복잡 도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함'
$criteria_good = '기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용된 경우'
$criteria_bad = '기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용되지 않은 경우'
$remediation = '기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 정책 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 활성 SQL 로그인 정책을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server login password policy flags"

try {
    $policy = Get-MssqlLoginPolicyCounts
    $total = $policy.Total
    $policyOff = $policy.PolicyOff
    $expiryOff = $policy.ExpiryOff
    $command_result = "활성 SQL 로그인 ${total}개, 정책 검사 비활성 ${policyOff}개, 만료 검사 비활성 ${expiryOff}개"
    if ($policyOff -gt 0 -or $expiryOff -gt 0) {
        $diagnosis_result = "VULNERABLE"
        $status = "취약"
        $inspection_summary = "비밀번호 정책 또는 만료 검사가 꺼진 활성 SQL 로그인이 있습니다."
    }
    else {
        $inspection_summary = "호스트에 실제 적용되는 복잡도와 최대 사용 기간을 기관 정책과 대조하세요."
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
