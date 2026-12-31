

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-06
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 비인가 상용 메신저 사용 금지
# @Description : 비인가 상용 메신저 프로그램의 사용을 금지하여 정보 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/user-item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-06"
$ITEM_NAME = "비인가 상용 메신저 사용 금지"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = 'Get-Process'
$lines = @()
$clientCandidate = $false
$knownNames = 'KakaoTalk|카카오톡|LINE|Telegram|WhatsApp|Slack|Discord|Skype|Teams|Zoom|NateOn|네이트온|WeChat|微信'
try {
    $processes = @(Invoke-CiipCommand { Get-Process -ErrorAction Stop })
    $clientCandidate = 'msmsgs' -in $processes.ProcessName
    $lines += "- 조회한 프로세스 수: $($processes.Count)"
    $lines += "- msmsgs 이름 후보: $(if ($clientCandidate) { '있음' } else { '없음' })"
    foreach ($process in $processes) {
        if ($process.ProcessName -match "^(?:msmsgs|ms-teams|msteams|SkypeApp|NateOnMain|WeChatAppEx|$knownNames)$") {
            $lines += "- 메신저 후보 프로세스: $($process.ProcessName)"
            if ($process.ProcessName -eq 'msmsgs') {
                try {
                    $candidatePath = $process.Path
                    if ([string]::IsNullOrWhiteSpace($candidatePath)) {
                        $lines += '- msmsgs 후보 실행 경로: 확인 불가'
                    } else {
                        $lines += "- msmsgs 후보 실행 경로: $candidatePath"
                    }
                } catch { $lines += '- msmsgs 후보 실행 경로: 확인 불가 (조회 실패)' }
            }
        }
    }
} catch { $lines += '- 프로세스 목록: 확인 불가' }
try {
    $service = Invoke-CiipCommand { Get-Service -Name Messenger -ErrorAction Stop }
    $lines += "- Messenger 서비스: $(if ($service.Status) { $service.Status } else { '확인 불가' })"
} catch {
    $lines += if ($_.FullyQualifiedErrorId -match '^NoServiceFoundForGivenName(,|$)') { '- Messenger 서비스: 없음' }
        else { '- Messenger 서비스: 확인 불가' }
}
try {
    $policy = Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' -ErrorAction Stop }
    $policyText = if ($null -ne $policy.Disabled) { $policy.Disabled }
        elseif ($null -ne $policy -and !$policy.PSObject.Properties['Disabled']) { '미설정' }
        else { '확인 불가' }
    $lines += "- Disabled 정책: $policyText"
} catch [System.Management.Automation.ItemNotFoundException] {
    $lines += '- Disabled 정책: 미설정'
} catch { $lines += '- Disabled 정책: 확인 불가' }

$inventoryComplete = $true
$installedCandidate = $false
$roots = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\SOFTWARE')
try {
    foreach ($hive in Invoke-CiipCommand { Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop } -Fields Name) {
        if ($hive.PSChildName -match '^S-1-(?:5-21|12-1)-[0-9-]+$') {
            $roots += "Registry::HKEY_USERS\$($hive.PSChildName)\Software"
        }
    }
} catch { $inventoryComplete = $false; $lines += '- 로드된 사용자 하이브: 확인 불가' }
foreach ($root in $roots) {
    try {
        $appPath = "$root\Microsoft\Windows\CurrentVersion\Uninstall\*"
        $query = "Get-ItemProperty -Path $(ConvertTo-CiipArgument $appPath) -ErrorAction Stop"
        $apps = Invoke-CiipCommand { Get-ItemProperty -Path "$root\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction Stop } -Display $query
        foreach ($app in $apps) {
            if ($app.DisplayName -match "(?<![a-z])(?:$knownNames)(?![a-z])") {
                $installedCandidate = $true
                $lines += "- 설치 프로그램 후보 ($root): $($app.DisplayName)"
            }
        }
    } catch { $inventoryComplete = $false; $lines += "- 설치 프로그램 ($root): 확인 불가" }
}
try {
    $packages = @(Invoke-CiipCommand { Get-AppxPackage -AllUsers -ErrorAction Stop } -Fields Name)
    $lines += '- Appx 조회 범위: 전체 사용자'
} catch {
    $inventoryComplete = $false
    $lines += '- Appx 전체 사용자: 확인 불가'
    try {
        $packages = @(Invoke-CiipCommand { Get-AppxPackage -ErrorAction Stop } -Fields Name)
        $lines += '- Appx 조회 범위: 현재 사용자'
    } catch { $packages = @(); $lines += '- Appx 현재 사용자: 확인 불가' }
}
foreach ($package in $packages) {
    if ($package.Name -match $knownNames) {
        $installedCandidate = $true
        $lines += "- Appx 후보: $($package.Name)"
    }
}
if ($inventoryComplete -and !$installedCandidate) { $lines += '- 설치 프로그램 후보: 없음' }

if ($clientCandidate) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = 'msmsgs 이름의 실행 프로세스가 있어 실제 제품 신원과 기관 승인 증적을 대조하세요. 이름이나 자체 제조사 정보만으로 Windows Messenger 실행을 확정하지 않습니다.'
} else {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '전체 사용자 설치 목록(미로드 프로필·휴대용 앱 포함)과 기관의 업무용 메신저 승인 증적을 대조하세요.'
}
$commandOutput = $lines -join "`n"

# 2. 결과 저장
$purpose = '상용 메신저 차단을 통하여 메신저를 이용한 개인 정보 및 내부 주요 정보 유출을 막기 위함'
$threat = '일반 사용자 PC에서 메신저 차단을 하지 않을 경우, 메신저를 통해 주요 정보가 유출되거나, 악성 코드가 유입될 위험이 존재함'
$criteria_good = 'WindowsMessenger가 실행 중지된 상태이거나 상용 메신저가 설치되지 않은 경우'
$criteria_bad = 'WindowsMessenger가 실행 중이거나 상용 메신저가 설치된 경우'
$remediation = '''WindowsMessenger를 실행하지 않음''설정 및 상용 메신저 삭제'

try {
    if ($null -ne $policy) {
        $ciipPrevent = if ($null -eq $policy.PreventRun) { '없음' } elseif ($policy.PreventRun -is [int]) { $policy.PreventRun } else { '확인 불가' }
        Add-CiipCommandResult -Display '$policy.PreventRun' -Value $ciipPrevent
    } elseif ($lines -contains '- Disabled 정책: 미설정') { $ciipPrevent = '키 없음' }
    else { $ciipPrevent = '확인 불가' }
    $commandOutput += "`n- 참고 Messenger 정책 PreventRun: $ciipPrevent"
} catch { $commandOutput += "`n- 참고 Messenger 정책 PreventRun: 확인 불가" }

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipPcSupplement $ITEM_ID) -join "`n")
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

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
