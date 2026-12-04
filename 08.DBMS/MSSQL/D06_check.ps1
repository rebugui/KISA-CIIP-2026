# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-06
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : DB사용자계정을개별적으로부여하여사용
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
$ITEM_ID = "D-06"
$ITEM_NAME = "DB사용자계정을개별적으로부여하여사용"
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
$commandExecuted = "read-only SQL Server login inventory and account usage review"

try {
    $usagePath = $env:CIIP_MSSQL_ACCOUNT_USAGE_EVIDENCE
    if ($usagePath -and (Test-Path -LiteralPath $usagePath -PathType Leaf)) {
        $accounts = Get-MssqlActiveLoginNames
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $reviewed = $shared = 0
        foreach ($line in (Get-Content -LiteralPath $usagePath -Encoding UTF8 -ErrorAction Stop)) {
            $fields = $line.Split([char]9)
            if ($fields.Count -ne 2 -or -not $accounts.Contains($fields[0]) -or
                -not $seen.Add($fields[0]) -or
                $fields[1] -cnotmatch '\A(?:INDIVIDUAL|SHARED|NON_INTERACTIVE|UNKNOWN)\z') {
                throw "Invalid SQL Server account usage evidence."
            }
            if ($fields[1] -cne 'UNKNOWN') { $reviewed++ }
            if ($fields[1] -ceq 'SHARED') { $shared++ }
        }
        $command_result = "전체 계정 $($accounts.Count)개, 사용 확인 ${reviewed}개, 공유 계정 ${shared}개"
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
