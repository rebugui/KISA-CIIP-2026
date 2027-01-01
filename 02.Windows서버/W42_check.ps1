# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-42
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 하
# @Title       : 이벤트 로그 관리 설정
# @Description : 이벤트 로그 파일 크기 및 보관 기간 적절 유지로 중요 로그 누락 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-42"
$ITEM_NAME = "이벤트 로그 관리 설정"
$SEVERITY = "하"
$CATEGORY = "4.로그관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check event log maximum size settings
$commandExecuted = '실행 없음: 이벤트 로그 설정 조회 전 중단'
try {
    $logNames = @('Application', 'System', 'Security')
    $logDetails = @()
    $violations = @()
    $unread = @()

    foreach ($logName in $logNames) {
        # One unreadable channel must not hide the sizes of the others.
        $log = $null
        try {
            $log = Invoke-CiipCommand { Get-WinEvent -ListLog $logName -ErrorAction SilentlyContinue } `
                -Display "Get-WinEvent -ListLog $(ConvertTo-CiipArgument $logName) -ErrorAction SilentlyContinue"
        } catch { }
        $size = 0L
        if (@($log).Count -ne 1 -or [string]$log.MaximumSizeInBytes -notmatch '^[0-9]+$' -or
            ![long]::TryParse([string]$log.MaximumSizeInBytes, [ref]$size)) {
            $logDetails += "- $logName 설정: 확인 불가"
            $unread += $logName
            continue
        }

        $logDetails += "- $logName 최대 크기: $($log.MaximumSizeInBytes)바이트"
        $logDetails += "- $logName LogMode: $(if ($null -eq $log.LogMode) { '확인 불가' } else { $log.LogMode })"
        if ($size -lt 10MB) {
            $violations += "${logName}: 최대 로그 크기 10,240KB 미만"
        }
    }

    if ($violations.Count -gt 0) {
        $finalResult = "VULNERABLE"
        $summary = $violations -join "; "
        $status = "취약"
    } elseif ($unread.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "설정을 조회하지 못한 로그의 최대 크기를 확인하세요: $($unread -join ', ')"
        $status = "수동진단"
    } else {
        # Windows Server 2008 and later cannot overwrite by age, so only the size is judged.
        $finalResult = "GOOD"
        $summary = "Application, System, Security 로그의 최대 크기가 모두 10,240KB 이상입니다. 이 Windows 버전은 덮어쓰기 일수를 지정할 수 없어 크기만으로 판정했으며, 실제 90일 보관 여부는 확인하지 않았습니다."
        $status = "양호"
    }

    $commandOutput = $logDetails -join "`n"

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 이벤트 로그 설정: 확인 불가'
}

# Define guideline variables
$purpose = "유사시 책임 추적을 위해 주요 이벤트가 누락되지 않도록 이벤트 로그 파일의 크기 및 보관 기간을 적절하게 유지하기 위함"
$threat = "이벤트 로그 파일의 크기가 충분하지 않으면 중요 로그가 저장되지 않을 위험이 있으며, 최대 보존 크기를 초과하는 경우 자동으로 덮어씀으로써 중요 로그의 손실 위험이 존재함"
$criteria_good = "최대 로그 크기'10,240KB 이상'으로 설정,'90일 이후 이벤트 덮어씀'을 설정한 경우"
$criteria_bad = "최대 로그 크기'10,240KB 미만'으로 설정, 이벤트 덮어씀 기간이'90일 이하로 설정된 경우"
$remediation = "최대 로그 크기 '10,204KB', '90일 이후 이벤트 덮어씀' 설정"

# Save results using lib
$summary += " KISA 원문 239쪽 조치방법의 10,204KB와 같은 쪽 판단기준·사례의 10,240KB가 달라, 이 점검은 판단기준의 10,240KB를 적용합니다."

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
} catch { $commandOutput += "`n- 참고 추가 조회: 확인 불가" }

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
