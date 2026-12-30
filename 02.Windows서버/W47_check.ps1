# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-47
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 화면 보호기 설정
# @Description : 화면보호기 설정으로 유휴 시간 내 불법적인 시스템 접근 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-47"
$ITEM_NAME = "화면 보호기 설정"
$SEVERITY = "상"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/user-item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check screen saver settings
$commandExecuted = '실행 없음: 설정 조회 전 중단'
$pendingQuery = $null
try {
    $effective = @{}
    $sources = @{}
    foreach ($path in 'HKCU:\Control Panel\Desktop','HKCU:\Software\Policies\Microsoft\Windows\Control Panel\Desktop') {
        try {
            $settings = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $path -ErrorAction Stop } `
                -Display "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop" `
                -Fields 'SCRNSAVE.EXE',ScreenSaveActive,ScreenSaveTimeOut,ScreenSaverIsSecure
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
    $commandOutput = @(
        foreach ($setting in 'SCRNSAVE.EXE','ScreenSaveActive','ScreenSaveTimeOut','ScreenSaverIsSecure') {
            $displayValue = if (!$effective.ContainsKey($setting)) { '미설정' }
                elseif ($null -eq $effective[$setting]) { '확인 불가' } else { Format-CiipValue $effective[$setting] }
            $origin = if ($sources[$setting]) { " ($($sources[$setting]))" } else { '' }
            "- $($setting): $displayValue$origin"
        }
    ) -join "`n"
    if (![string]::IsNullOrWhiteSpace($effective['SCRNSAVE.EXE']) -and
        $effective.ScreenSaveActive -eq '1' -and $effective.ScreenSaverIsSecure -eq '1' -and
        $validTimeout -and $timeout -gt 0 -and $timeout -le 600) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '현재 사용자의 화면보호기가 활성이고 대기시간은 10분 이하이며 해제 암호를 사용합니다.'
        # 다른 사용자 프로필은 존재만 확인하고 설정은 읽지 않는다.
        try {
            $currentSid = Invoke-CiipCommand { [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
            $pendingQuery = "Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop"
            $profiles = @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction Stop)
            $profileSids = @($profiles | ForEach-Object { [pscustomobject]@{ SID = $_.PSChildName } })
            Add-CiipCommandResult -Display $pendingQuery -Value $profileSids -Fields SID
            $pendingQuery = $null
            $others = @($profiles |
                Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$' -and $_.PSChildName -ne $currentSid })
            if ($others.Count) {
                $finalResult = 'MANUAL'
                $status = '수동진단'
                $summary = '현재 사용자는 기준을 충족하지만 점검하지 않은 다른 사용자 프로필이 있습니다.'
                $commandOutput += "`n- 점검하지 않은 사용자 프로필: $($others.Count)개"
                foreach ($profile in $others) {
                    $commandOutput += "`n- 미점검 프로필 SID: $($profile.PSChildName)"
                }
            }
        } catch {
            $finalResult = 'MANUAL'
            $status = '수동진단'
            $summary = '다른 사용자 프로필의 존재 여부를 확인할 수 없습니다.'
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
            $commandOutput += "`n- 프로필 목록: 확인 불가"
        }
    } else {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '현재 사용자의 화면보호기 실행 설정, 대기시간 또는 해제 암호가 기준을 충족하지 않습니다.'
        # 대기시간 값을 해석할 수 없고 다른 조건은 충족하면 확인 필요
        if (!$validTimeout -and $null -ne $effective['ScreenSaveTimeOut'] -and
            ![string]::IsNullOrWhiteSpace($effective['SCRNSAVE.EXE']) -and
            $effective.ScreenSaveActive -eq '1' -and $effective.ScreenSaverIsSecure -eq '1') {
            $finalResult = 'MANUAL'
            $status = '수동진단'
            $summary = '화면보호기 대기시간 값을 해석할 수 없어 확인이 필요합니다.'
        }
    }
} catch {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '현재 사용자 설정 또는 정책을 조회할 수 없습니다.'
    $commandOutput = '- 현재 사용자 화면 보호기 설정: 확인 불가'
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
