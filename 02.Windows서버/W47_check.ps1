# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-04-20
# ============================================================================
# [점검 항목 상세]
# @ID          : W-47
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 화면보호기설정
# @Description : 화면보호기 설정으로 유휴 시간 내 불법적인 시스템 접근 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-47"
$ITEM_NAME = "화면보호기설정"
$SEVERITY = "상"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/user-item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check screen saver settings
$commandExecuted = 'Get-ItemProperty (HKCU Desktop 및 사용자 화면 보호기 정책)'
try {
    $effective = @{}
    foreach ($path in 'HKCU:\Control Panel\Desktop','HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop') {
        try {
            $settings = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            continue
        }
        foreach ($name in 'SCRNSAVE.EXE','ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure') {
            $property = $settings.PSObject.Properties[$name]
            if ($null -ne $property) { $effective[$name] = $property.Value }
        }
    }
    $timeout = 0
    $validTimeout = [int]::TryParse([string]$effective['ScreenSaveTimeOut'], [ref]$timeout)
    $commandOutput = "SCRNSAVE.EXE: $($effective['SCRNSAVE.EXE']) / Active: $($effective.ScreenSaveActive) / Timeout: $($effective.ScreenSaveTimeOut) / Secure: $($effective.ScreenSaverIsSecure)"
    if (![string]::IsNullOrWhiteSpace($effective['SCRNSAVE.EXE']) -and
        $effective.ScreenSaveActive -eq '1' -and $effective.ScreenSaverIsSecure -eq '1' -and
        $validTimeout -and $timeout -gt 0 -and $timeout -le 600) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '현재 사용자의 화면보호기가 활성이고 대기시간은 10분 이하이며 해제 암호를 사용합니다.'
    } else {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '현재 사용자의 화면보호기 실행 설정, 대기시간 또는 해제 암호가 기준을 충족하지 않습니다.'
    }
} catch {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '현재 사용자 설정 또는 정책을 조회할 수 없습니다.'
    $commandOutput = "진단 실패: $_"
}

# 2. lib를 통한 결과 저장
$purpose = "사용자가 일정 시간 동안 아무런 작업을 수행하지 않으면 자동으로 로그오프 되거나 워크스테이션이 잠기도록 설정하여, 유휴 시간 내 불법적인 시스템 접근을 차단하기 위함"
$threat = "화면 보호기 설정을 하지 않으면 사용자가 자리를 비운 사이에 임의의 사용자가 해당 시스템에 접근하여 중요 정보를 유출하거나, 악의적인 행위를 통해 시스템 운영에 악영향을 미칠 위험이 존재함"
$criteria_good = "화면 보호기를 설정하고 대기 시간이 10분 이하의 값으로 설정되어 있으며, 화면 보호기 해제를 위한 암호를 사용하는 경우"
$criteria_bad = "화면 보호기가 설정되지 않았거나 암호를 사용하지 않거나, 화면 보호기 대기 시간이 10분을 초과한 값으로 설정된 경우"
$remediation = "화면 보호기 사용, 대기 시간 10분 이하, 해제를 위한 암호 사용"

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

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
