

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-14
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 바이러스 백신 프로그램에서 제공하는 실시간 감시 기능 활성화
# @Description : 바이러스 백신 프로그램의 실시간 감시 기능 활성화 상태 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-14"
$ITEM_NAME = "바이러스 백신 프로그램에서 제공하는 실시간 감시 기능 활성화"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$details = @()
$enabled = $false
$disabled = $false
$passive = ''
try {
    $defender = @(Invoke-CiipCommand { Get-MpComputerStatus -ErrorAction Stop } -Fields RealTimeProtectionEnabled,AMRunningMode)
    if ($defender.Count -eq 1 -and $defender[0].RealTimeProtectionEnabled -is [bool]) {
        $enabled = $defender[0].RealTimeProtectionEnabled
        $disabled = !$enabled
        $details += "- Defender 실시간 감시: $(if ($enabled) { '활성' } else { '비활성' })"
        # 수동 모드의 Defender는 다른 백신을 돕기만 하므로 켜져 있다고 나와도 양호로 보지 않는다.
        $mode = [string]$defender[0].AMRunningMode
        if ($mode) { $details += "- Defender 실행 모드: $mode" }
        if ($enabled -and $mode -match 'Passive|EDR Block|Not running') { $enabled = $false; $passive = $mode }
    } else {
        $details += "- Defender RealTimeProtectionEnabled: 확인 불가"
    }
} catch {
    $details += '- Defender 실시간 감시: 확인 불가 (조회 실패)'
}

if ($enabled) {
    $finalResult = "GOOD"
    $summary = "Windows Defender 백신 실시간 감시 기능 활성화됨"
    $status = "양호"
} else {
    $finalResult = "MANUAL"
    $status = "수동진단"
    $summary = "활성 실시간 감시를 확인하지 못했습니다. 설치된 백신 목록 및 제품 관리 화면에서 실시간 보호 상태를 확인하세요."
    if ($passive) { $summary = "Windows Defender가 주 백신으로 동작하지 않습니다(실행 모드: $passive). 함께 설치된 다른 백신의 실시간 보호 상태를 제품 관리 화면에서 확인하세요." }
    try {
        $products = @(Invoke-CiipCommand { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop } -Fields displayName,instanceGuid,productState)
        $details += "- SecurityCenter2 등록 항목 수: $($products.Count)"
        foreach ($product in $products) {
            $details += "- 등록 백신: $($product.displayName) (productState: $($product.productState))"
        }
        # 다른 백신이 등록되어 있으면 그 제품의 실시간 감시 상태를 알 수 없으므로 수동진단으로 둔다.
        $others = @($products | Where-Object {
            ([string]$_.instanceGuid).Trim('{', '}') -ne 'd68ddc3a-831f-4fae-9e44-da132c1acf46' -and
            $_.displayName -notmatch '^(Windows|Microsoft) Defender( Antivirus)?$'
        })
        # 보안 센터 서비스가 꺼져 있으면 다른 백신이 있어도 목록에 나오지 않는다.
        $center = '확인 불가'
        if ($disabled -and !$others.Count) {
            try { $center = [string](Invoke-CiipCommand { Get-Service -Name wscsvc -ErrorAction Stop }).Status } catch { }
            $details += "- Windows 보안 센터 서비스(wscsvc): $(if ($center) { $center } else { '확인 불가' })"
            if ($center -eq 'StartPending') {
                $summary = 'Windows Defender 실시간 감시가 꺼져 있고 보안 센터 서비스가 시작 중입니다. 시작이 끝나면 다시 점검하세요.'
            } elseif ($center -eq 'Stopped') {
                $summary = 'Windows Defender 실시간 감시가 꺼져 있고 보안 센터 서비스가 중지되어 있습니다. 서비스 상태를 확인한 뒤 다시 점검하세요.'
            } elseif ($center -ne 'Running') {
                $summary = 'Windows Defender 실시간 감시가 꺼져 있습니다. 보안 센터 서비스 상태와 조회 권한을 확인한 뒤 다시 점검하세요.'
            }
        }
        $details += "- 다른 등록 백신: $(if ($others.Count) { "$($others.Count)개" } elseif ($disabled -and $center -ne 'Running') { '확인 불가' } else { '없음' })"
        if ($disabled -and !$others.Count -and $center -eq 'Running') {
            $finalResult = "VULNERABLE"
            $status = "취약"
            $summary = "Windows Defender 실시간 감시가 꺼져 있고 등록된 다른 백신이 없습니다. Windows 보안 센터에 등록되지 않는 백신을 쓰는지 확인하세요."
        }
    } catch {
        $details += '- SecurityCenter2 등록 목록: 확인 불가 (조회 실패)'
        $summary += ' 보안 센터의 백신 등록 목록을 조회할 수 있을 때 다시 점검하세요.'
    }
}
$commandOutput = $details -join "`n"

# 2. Define guideline variables
$purpose = '사용자가 인터넷(이동식 저장 매체 포함)을 통해 파일을 다운로드하거나 다운로드 받은 파일을 실행할 경우 백신 프로그램이 악성 코드 감염을 실시간으로 점검하고 있는지 확인하기 위함'
$threat = '백신 프로그램의 실시간 감시 기능이 적용되어 있지 않을 경우, 악성 코드에 대해 실시간 감지가 이루어지지 않아 시스템 사용자가 인터넷(이동식 저장 매체 포함)을 통한 파일 다운로드나 실행 시 악성 코드가 감염될 위험이 존재함'
$criteria_good = '설치된 백신의 실시간 감시 기능이 활성화된 경우'
$criteria_bad = '백신이 설치되어 있지 않거나 실시간 감시 기능이 비활성화된 경우'
$remediation = '바이러스 백신 실시간 감시 기능 설정'

# 3. Save results using Save-DualResult
try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $ciipV3Scope = Get-CiipV3NoteScope $others '8.0'
    if ($ciipV3Scope) {
        $commandOutput += "`n- 참고 V3IS80: $ciipV3Scope"
        $ciipV3 = 'HKLM:\SOFTWARE\AhnLab\V3IS80\sysmon'
        $ciipMonitor = Get-CiipRegistryNote $ciipV3 sysmonuse 'V3IS80 실시간 감시 저장값'
        $commandOutput += $ciipMonitor
        if ($ciipMonitor -match 'sysmonuse=0$') {
            $commandOutput += Get-CiipRegistryNote $ciipV3 restart 'V3IS80 재시작 저장값'
        }
    }
    if ($others.displayName -match 'ALYac|알약') {
        $commandOutput += (Get-CiipAlyacNote realtimeMonitorUse) -join ''
        $ciipAvServices = @(Invoke-CiipCommand {
            Get-CimInstance -ClassName Win32_Service -Filter "DisplayName LIKE '%ALYac%' OR DisplayName LIKE '%알약%'" -ErrorAction Stop
        } -Fields DisplayName,State)
        $ciipAvStates = @($ciipAvServices | ForEach-Object { "$($_.DisplayName) $($_.State)" })
        $commandOutput += "`n- 참고 알약 서비스 (실시간 감시 여부 미확인): $(if ($ciipAvStates) { $ciipAvStates -join ', ' } else { '일치하는 서비스 없음' })"
    }
} catch { $commandOutput += "`n- 참고 백신 감시 설정·서비스: 확인 불가" }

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
    -CommandExecuted $(if ($enabled) { 'Get-MpComputerStatus' } else { 'Get-MpComputerStatus; Get-CimInstance -Namespace ''root/SecurityCenter2'' -ClassName AntiVirusProduct' }) `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
