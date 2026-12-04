# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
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

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"
. (Join-Path $LIB_DIR "mssql_login_inventory.ps1")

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
$commandExecuted = "read-only SQL Server login inventory and approval review"

try {
    $approvalPath = $env:CIIP_MSSQL_APPROVED_ACCOUNTS
    if ($approvalPath -and (Test-Path -LiteralPath $approvalPath -PathType Leaf)) {
        $approved = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($line in (Get-Content -LiteralPath $approvalPath -Encoding UTF8 -ErrorAction Stop)) {
            if ($line -cmatch '^[ ]*$|[\x00-\x1f\x7f]') {
                throw "Invalid SQL Server account approval."
            }
            $null = $approved.Add($line)
        }
        $accounts = Get-MssqlActiveLoginNames
        $unapproved = @($accounts | Where-Object { -not $approved.Contains($_) }).Count
        $command_result = "전체 활성 계정 $($accounts.Count)개, 미승인 계정 ${unapproved}개"
        if ($unapproved -gt 0) {
            $diagnosis_result = "VULNERABLE"
            $status = "취약"
            $inspection_summary = "카탈로그에서 승인 목록에 없는 활성 계정을 확인했습니다."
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
