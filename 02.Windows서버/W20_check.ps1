# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-20
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : NetBIOS 바인딩 서비스 구동 점검
# @Description : NetBIOS over TCP/IP 비활성화 여부 점검으로 NetBIOS 관련 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-20"
$ITEM_NAME = "NetBIOS 바인딩 서비스 구동 점검"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check NetBIOS over TCP/IP settings
$commandExecuted = '실행 없음: 어댑터 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IP 사용 어댑터의 유효 NetBIOS 설정을 확인하십시오.'
try {
    $interfaces = @(Invoke-CiipCommand { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop })
    $enabled = $false
    $unknown = $false
    $details = @("- IP 사용 어댑터 수: $($interfaces.Count)")
    foreach ($interface in $interfaces) {
        $option = $interface.TcpipNetbiosOptions
        $optionText = if ($null -eq $option) { '확인 불가' } else { $option }
        # 0은 DHCP 서버의 설정을 따르고, 고정 IP에서는 NetBIOS를 사용한다.
        $static = $false
        if ($null -ne $option -and $option -eq 0) {
            if ($interface.DHCPEnabled -isnot [bool]) { $optionText = '0 (기본값, DHCP 사용 여부 확인 불가)' }
            elseif ($interface.DHCPEnabled) { $optionText = '0 (기본값, DHCP 서버 설정 확인 필요)' }
            elseif (@($interface.IPAddress | Where-Object { $_ -match '\A[0-9]+(\.[0-9]+){3}\z' }).Count) {
                $optionText = '0 (기본값, 고정 IP라서 NetBIOS 사용)'
                $static = $true
            } else { $optionText = '0 (기본값, IPv4 주소 확인 불가)' }
        }
        $details += "- 어댑터 $($interface.InterfaceIndex) TcpipNetbiosOptions: $optionText"
        if ($static -or ($null -ne $option -and $option -eq 1)) { $enabled = $true }
        elseif ($null -eq $option -or $option -ne 2) { $unknown = $true }
    }
    $commandOutput = $details -join [Environment]::NewLine
    if ($enabled) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IP 사용 어댑터에서 NetBIOS 활성 설정을 확인했습니다.'
    } elseif ($interfaces.Count -gt 0 -and !$unknown) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '확인한 모든 IP 사용 어댑터에서 NetBIOS가 비활성화되어 있습니다.'
    }
} catch {
    $commandOutput = '- IP 사용 어댑터 설정: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "NetBIOS와 TCP/IP 바인딩을 제거하여 TCP/IP를 거치게 되는 파일 공유 서비스를 제공하지 못하도록하고, 인터넷에서의 공유 자원에 대한 접근 시도를 방지하고자 함"
$threat = "인터넷에 직접 연결된 윈도우 시스템에서 NetBIOS TCP/IP 바인딩이 활성화되어 있으면 공격자가 네트워크 공유 자원을 사용할 위험이 존재함"
$criteria_good = "TCP/IP와 NetBIOS 간의 바인딩이 제거되어 있는 경우"
$criteria_bad = "TCP/IP와 NetBIOS 간의 바인딩이 제거되어 있지 않은 경우"
$remediation = "네트워크 제어판을 이용하여 TCP/IP와 NetBIOS 간의 바인딩(binding)제거"

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    foreach ($ciipAdapter in $interfaces) {
        if ($null -eq $ciipAdapter.TcpipNetbiosOptions -or $ciipAdapter.TcpipNetbiosOptions -ne 0 -or
            $ciipAdapter.DHCPEnabled -isnot [bool] -or !$ciipAdapter.DHCPEnabled) { continue }
        $ciipGuid = [guid]::Empty
        $ciipLabel = "어댑터 $($ciipAdapter.InterfaceIndex) NetBT DHCP 저장값 (현재 적용 여부 미확인)"
        if ([guid]::TryParse([string]$ciipAdapter.SettingID, [ref]$ciipGuid) -and $ciipGuid -ne [guid]::Empty) {
            $ciipAdapterKey = "HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_$($ciipGuid.ToString('B'))"
            $commandOutput += Get-CiipRegistryNote $ciipAdapterKey DhcpNetbiosOptions $ciipLabel
        } else { $commandOutput += "`n- 참고 $($ciipLabel): 확인 불가 (SettingID 미확인)" }
    }
} catch { $commandOutput += "`n- 참고 DhcpNetbiosOptions: 확인 불가" }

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
