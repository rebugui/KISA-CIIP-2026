# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : W-42
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 하
# @Title       : 이벤트로그관리설정
# @Description : 이벤트 로그 파일 크기 및 보관 기간 적절 유지로 중요 로그 누락 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-42"
$ITEM_NAME = "이벤트로그관리설정"
$SEVERITY = "하"
$CATEGORY = "4.로그관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check event log maximum size settings
try {
    $logNames = @('Application', 'System', 'Security')
    $logDetails = @()
    $violations = @()

    foreach ($logName in $logNames) {
        $log = Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue
        if (-not $log -or $null -eq $log.MaximumSizeInBytes -or $null -eq $log.LogMode) {
            $logDetails += "${logName}: 설정 조회 불가"
            continue
        }

        $logDetails += "${logName}: $($log.MaximumSizeInBytes) bytes, LogMode=$($log.LogMode)"
        if ($log.MaximumSizeInBytes -lt 10MB) {
            $violations += "${logName}: 최대 로그 크기 10,240KB 미만"
        }
        if ($log.LogMode -eq 'Circular') {
            $violations += "${logName}: 용량 도달 시 보존 기간과 관계없이 덮어씀"
        }
    }

    if ($violations.Count -gt 0) {
        $finalResult = "VULNERABLE"
        $summary = $violations -join "; "
        $status = "취약"
    } else {
        $finalResult = "MANUAL"
        $summary = "조회가 불가능한 채널의 설정과 실제 90일 로그 보존 정책을 확인하세요."
        $status = "수동진단"
    }

    $commandExecuted = "Get-WinEvent -ListLog Application, System, Security"
    $commandOutput = $logDetails -join "`n"

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandExecuted = "Get-WinEvent -ListLog Application, System, Security"
    $commandOutput = "진단 실패: $_"
}

# Define guideline variables
$purpose = "유사시 책임 추적을 위해 주요 이벤트가 누락되지 않도록 이벤트 로그 파일의 크기 및 보관 기간을 적절하게 유지하기 위함"
$threat = "이벤트 로그 파일의 크기가 충분하지 않으면 중요 로그가 저장되지 않을 위험이 있으며, 최대 보존 크기를 초과하는 경우 자동으로 덮어씀으로써 중요 로그의 손실 위험이 존재함"
$criteria_good = "최대 로그 크기'10,240KB 이상'으로 설정,'90일 이후 이벤트 덮어씀'을 설정한 경우"
$criteria_bad = "최대 로그 크기'10,240KB 미만'으로 설정, 이벤트 덮어 씀 기간이'90일 이하로 설정된 경우"
$remediation = "최대 로그 크기 '10,204KB', '90일 이후 이벤트 덮어씀' 설정"

# Save results using lib
$summary += " KISA 원문 239쪽 조치방법의 10,204KB와 같은 쪽 판단기준·사례의 10,240KB가 달라, 이 점검은 판단기준의 10,240KB를 적용합니다."

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
