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
$interfaces = @()
$unused = @()
try {
    $enabled = $false
    $unknown = $false
    try {
        $interfaces = @(Invoke-CiipCommand { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop })
        $details = @("- IP 사용 어댑터 수: $($interfaces.Count)")
    } catch {
        $unknown = $true
        $details = @('- IP 사용 어댑터 설정: 확인 불가')
    }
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
    # IP를 쓰지 않는 어댑터는 WMI 값이 없으면 레지스트리의 저장값을 본다.
    $unusedEnabled = $false
    $unusedUnknown = $false
    $netbtPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces'
    try {
        $unused = @(Invoke-CiipCommand { Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=False' -ErrorAction Stop })
        $details += "- IP를 쓰지 않는 어댑터 수: $($unused.Count)"
    } catch {
        $unusedUnknown = $true
        $details += '- IP를 쓰지 않는 어댑터: 확인 불가'
    }
    foreach ($interface in $unused) {
        $option = $interface.TcpipNetbiosOptions
        $source = 'TcpipNetbiosOptions'
        $adapterGuid = [guid]::Empty
        if ($null -eq $option -and [guid]::TryParse([string]$interface.SettingID, [ref]$adapterGuid)) {
            $source = 'NetbiosOptions 저장값'
            $adapterKey = "$netbtPath\Tcpip_$($adapterGuid.ToString('B'))"
            try {
                $option = (Invoke-CiipCommand { Get-ItemProperty -LiteralPath $adapterKey -ErrorAction Stop } `
                    -Display "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $adapterKey) -ErrorAction Stop").NetbiosOptions
            } catch [System.Management.Automation.ItemNotFoundException] {
            } catch {
                $unusedUnknown = $true
                $source = 'NetbiosOptions 저장값 확인 불가'
            }
        }
        $meaning = if ($null -eq $option) { '값 없음' } else {
            switch ([string]$option) { '0' { '0 (기본값)' }; '1' { '1 (사용)' }; '2' { '2 (사용 안 함)' }; default { "$option (알 수 없는 값)" } }
        }
        if ($option -eq 1) { $unusedEnabled = $true }
        $details += "- IP를 쓰지 않는 어댑터 $($interface.InterfaceIndex) $($source): $meaning"
    }
    $commandOutput = $details -join [Environment]::NewLine
    if ($enabled) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IP 사용 어댑터에서 NetBIOS 활성 설정을 확인했습니다.'
    } elseif ($interfaces.Count -gt 0 -and !$unknown -and $unusedEnabled) {
        $summary = 'IP 사용 어댑터에서는 NetBIOS가 비활성화되어 있지만, IP를 쓰지 않는 어댑터에 NetBIOS 사용 설정이 남아 있습니다. 이 어댑터를 사용할 예정이면 NetBIOS를 끄십시오.'
    } elseif ($interfaces.Count -gt 0 -and !$unknown -and $unusedUnknown) {
        $summary = 'IP 사용 어댑터에서는 NetBIOS가 비활성화되어 있지만, IP를 쓰지 않는 어댑터의 NetBIOS 설정을 읽지 못했습니다. 설정을 직접 확인하십시오.'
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

try {
    $ciipStates = @('연결 끊김','연결 중','연결됨','연결 해제 중','하드웨어 없음','하드웨어 사용 안 함','하드웨어 오류','미디어 연결 끊김','인증 중','인증 성공','인증 실패','잘못된 주소','자격 증명 필요')
    $ciipCards = @{}
    try {
        foreach ($ciipCard in @(Invoke-CiipCommand { Get-CimInstance Win32_NetworkAdapter -ErrorAction Stop } -Fields Index,Name,NetConnectionID,NetConnectionStatus)) {
            $ciipCards[[string]$ciipCard.Index] = $ciipCard
        }
    } catch { $commandOutput += "`n- 참고 어댑터 연결 상태: 확인 불가" }
    foreach ($ciipAdapter in @($interfaces) + @($unused)) {
        $ciipCard = $ciipCards[[string]$ciipAdapter.Index]
        $ciipCode = $ciipCard.NetConnectionStatus
        $ciipState = if (!$ciipCard) { '확인 불가' } elseif ($null -eq $ciipCode) { '값 없음' }
            elseif ([int]$ciipCode -lt $ciipStates.Count) { "$($ciipStates[[int]$ciipCode]) ($ciipCode)" } else { "$ciipCode" }
        $ciipName = @($ciipCard.NetConnectionID, $ciipAdapter.Description, $ciipCard.Name | Where-Object { $_ } | Select-Object -Unique -First 2) -join ', '
        $ciipIp = @($ciipAdapter.IPAddress | Where-Object { $_ }) -join ', '
        $commandOutput += "`n- 참고 어댑터 $($ciipAdapter.InterfaceIndex): 이름 $(if ($ciipName) { $ciipName } else { '없음' }), IP 사용 $(if ($ciipAdapter.IPEnabled) { '예' } else { '아니요' }), 연결 상태 $ciipState, IP $(if ($ciipIp) { $ciipIp } else { '없음' })"
    }
    $ciipKeys = @(Invoke-CiipCommand {
        foreach ($ciipKey in (Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces' -ErrorAction Stop)) {
            [pscustomobject]@{ Interface = $ciipKey.PSChildName; NetbiosOptions = $ciipKey.GetValue('NetbiosOptions')
                NameServerList = @($ciipKey.GetValue('NameServerList')) -join ' '; DhcpNameServerList = @($ciipKey.GetValue('DhcpNameServerList')) -join ' ' }
        }
    } -Fields Interface,NetbiosOptions,NameServerList,DhcpNameServerList)
    if (!$ciipKeys.Count) { $commandOutput += "`n- 참고 NetBT 인터페이스 저장값: 없음" }
    foreach ($ciipKey in $ciipKeys) {
        $ciipOwner = @(@($interfaces) + @($unused) | Where-Object { $_.SettingID -and "Tcpip_$($_.SettingID)" -eq $ciipKey.Interface })
        $commandOutput += "`n- 참고 NetBT $($ciipKey.Interface) ($(if ($ciipOwner.Count) { "어댑터 $($ciipOwner[0].InterfaceIndex)" } else { '대응하는 어댑터 없음' })): " +
            (('NetbiosOptions','NameServerList','DhcpNameServerList' | ForEach-Object { "$_=$(if ([string]$ciipKey.$_) { $ciipKey.$_ } else { '없음' })" }) -join ', ')
    }
} catch { $commandOutput += "`n- 참고 NetBT 인터페이스 저장값: 확인 불가" }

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
