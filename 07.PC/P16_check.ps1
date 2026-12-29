

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-16
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 화면 보호기 대기 시간 설정 및 재시작 시 암호 보호 설정
# @Description : 화면 보호기 대기 시간 설정 및 재시작 시 암호 보호 기능 활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/user-item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-16"
$ITEM_NAME = "화면 보호기 대기 시간 설정 및 재시작 시 암호 보호 설정"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check screensaver settings
$commandExecuted = '실행 없음: 설정 조회 전 중단'
$fields = 'SCRNSAVE.EXE','ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure'
try {
    $effective = @{}
    $sources = @{}
    foreach ($path in 'HKCU:\Control Panel\Desktop','HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop') {
        try {
            $query = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
            $settings = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $path -ErrorAction Stop } -Display $query -Fields $fields
        } catch [System.Management.Automation.ItemNotFoundException] {
            continue
        }
        foreach ($name in 'SCRNSAVE.EXE','ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure') {
            $property = $settings.PSObject.Properties[$name]
            if ($null -ne $property) {
                $effective[$name] = $property.Value
                $sources[$name] = $path
            }
        }
    }
    $timeout = 0
    $validTimeout = [int]::TryParse([string]$effective['ScreenSaveTimeOut'], [ref]$timeout)
    $commandOutput = @(foreach ($field in $fields) {
        $origin = if ($sources[$field]) { " ($($sources[$field]))" } else { '' }
        "- ${field}: $(if ($null -ne $effective[$field]) { Format-CiipValue $effective[$field] } else { '확인 불가 (값 없음)' })$origin"
    }) -join "`n"
    if (![string]::IsNullOrWhiteSpace($effective['SCRNSAVE.EXE']) -and
        $effective.ScreenSaveActive -eq '1' -and $effective.ScreenSaverIsSecure -eq '1' -and
        $validTimeout -and $timeout -gt 0 -and $timeout -le 600) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '현재 사용자의 화면보호기가 활성이고 대기시간은 10분 이하이며 해제 암호를 사용합니다.'
    } else {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        # 대기시간 값을 해석할 수 없고 다른 조건은 충족하면 확인 필요
        if (!$validTimeout -and $null -ne $effective['ScreenSaveTimeOut'] -and
            ![string]::IsNullOrWhiteSpace($effective['SCRNSAVE.EXE']) -and
            $effective.ScreenSaveActive -eq '1' -and $effective.ScreenSaverIsSecure -eq '1') {
            $finalResult = 'MANUAL'
            $status = '수동진단'
        }
        $summary = '현재 사용자의 화면보호기 실행 설정, 대기시간 또는 해제 암호가 기준을 충족하지 않습니다.'
    }
    if ($finalResult -eq 'MANUAL') { $summary = '화면보호기 대기시간 값을 해석할 수 없어 확인이 필요합니다.' }
} catch {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '현재 사용자 설정 또는 정책을 조회할 수 없습니다.'
    $commandOutput = '- 화면 보호기 정책: 확인 불가 (조회 실패)'
}

# 2. Define guideline variables
$purpose = '사용자가 일정 시간 동안 아무런 작업을 수행하지 않을 경우, 자동으로 로그오프되거나 워크스테이션이 잠기도록하기 위함'
$threat = '화면 보호기가 작동하지 않거나 재시작 시 비밀번호를 설정하지 않는다면, 사용자가 자리를 비운 사이 임의의 사용자가 해당 시스템에 접근하여 중요 정보를 유출하거나, 악의적인 행위를 통해 시스템 운영에 악영향을 미칠 수 있는 위험이 존재함'
$criteria_good = '화면 보호기 설정(대기 시간 10분 이하)및 비밀번호로 보호가 설정된 경우'
$criteria_bad = '화면 보호기 설정(대기 시간 10분 초과)및 비밀번호로 보호가 설정되지 않은 경우'
$remediation = '화면 보호기 설정 및 비밀번호 보호 설정'

# 3. Save results using Save-DualResult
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
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
