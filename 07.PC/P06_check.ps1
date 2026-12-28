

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
    $processes = @(Get-Process -ErrorAction Stop)
    $clientCandidate = 'msmsgs' -in $processes.ProcessName
    $lines += "Process 조회 완료: $($processes.Count)개; msmsgs 이름 후보=$clientCandidate"
    foreach ($process in $processes) {
        if ($process.ProcessName -match "^(?:msmsgs|ms-teams|msteams|SkypeApp|NateOnMain|WeChatAppEx|$knownNames)$") {
            $lines += "Process: $($process.ProcessName)"
            if ($process.ProcessName -eq 'msmsgs') {
                $lines += 'msmsgs 이름 후보: 프로세스 이름만으로 Windows Messenger 제품 신원을 확정하지 않음'
                try {
                    $candidatePath = $process.Path
                    if ([string]::IsNullOrWhiteSpace($candidatePath)) {
                        $lines += 'msmsgs 후보 실행 경로 미확인'
                    } else {
                        $lines += "msmsgs 후보 실행 경로: $candidatePath"
                    }
                } catch { $lines += 'msmsgs 후보 실행 경로 조회 실패' }
            }
        }
    }
} catch { $lines += "Process query: $($_.Exception.Message)" }
try {
    $commandExecuted += '; Get-Service -Name Messenger'
    $service = Get-Service -Name Messenger -ErrorAction Stop
    if ($service) { $lines += "Messenger service: $($service.Status)" }
} catch { $lines += "Messenger service query: $($_.Exception.Message)" }
try {
    $commandExecuted += '; Get-ItemProperty -Path ''HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client'' -Name Disabled'
    $policy = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Messenger\Client' -Name Disabled -ErrorAction Stop
    $lines += "Disabled policy: $($policy.Disabled)"
} catch { $lines += "Disabled policy query: $($_.Exception.Message)" }

$roots = @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\SOFTWARE')
try {
    $commandExecuted += '; Get-ChildItem ''Registry::HKEY_USERS'''
    foreach ($hive in Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop) {
        if ($hive.PSChildName -match '^S-1-(?:5-21|12-1)-[0-9-]+$') {
            $roots += "Registry::HKEY_USERS\$($hive.PSChildName)\Software"
        }
    }
} catch { $lines += "Loaded user hives: $($_.Exception.Message)" }
foreach ($root in $roots) {
    try {
        $commandExecuted += "; Get-ItemProperty -Path '$root\Microsoft\Windows\CurrentVersion\Uninstall\*'"
        $apps = Get-ItemProperty -Path "$root\Microsoft\Windows\CurrentVersion\Uninstall\*" -ErrorAction Stop
        foreach ($app in $apps) {
            if ($app.DisplayName -match "(?<![a-z])(?:$knownNames)(?![a-z])") {
                $lines += "Registry candidate ($root): $($app.DisplayName)"
            }
        }
    } catch { $lines += "Uninstall query ($root): $($_.Exception.Message)" }
}
try {
    $commandExecuted += '; Get-AppxPackage -AllUsers'
    $packages = @(Get-AppxPackage -AllUsers -ErrorAction Stop)
    $lines += 'Appx scope: all users'
} catch {
    $lines += "Appx all users query: $($_.Exception.Message)"
    try {
        $commandExecuted += '; Get-AppxPackage'
        $packages = @(Get-AppxPackage -ErrorAction Stop)
        $lines += 'Appx scope: current user'
    } catch { $packages = @(); $lines += "Appx current user query: $($_.Exception.Message)" }
}
foreach ($package in $packages) {
    if ($package.Name -match $knownNames) { $lines += "Appx candidate: $($package.Name)" }
}

if ($clientCandidate) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = 'msmsgs 이름의 실행 프로세스가 있어 실제 제품 신원과 기관 승인 증적을 대조하세요. 이름이나 자체 제조사 정보만으로 Windows Messenger 실행을 확정하지 않습니다.'
} else {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '전체 사용자 설치 목록(미로드 프로필·휴대용 앱 포함)과 기관의 업무용 메신저 승인 증적을 대조하세요.'
}
$commandOutput = $lines -join "`r`n"

# 2. 결과 저장
$purpose = '상용 메신저 차단을 통하여 메신저를 이용한 개인 정보 및 내부 주요 정보 유출을 막기 위함'
$threat = '일반 사용자 PC에서 메신저 차단을 하지 않을 경우, 메신저를 통해 주요 정보가 유출되거나, 악성 코드가 유입될 위험이 존재함'
$criteria_good = 'WindowsMessenger가 실행 중지된 상태이거나 상용 메신저가 설치되지 않은 경우'
$criteria_bad = 'WindowsMessenger가 실행 중이거나 상용 메신저가 설치된 경우'
$remediation = '''WindowsMessenger를 실행하지 않음''설정 및 상용 메신저 삭제'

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
