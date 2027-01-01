# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-32
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : DNS 서비스 구동 점검
# @Description : DNS 서비스 동적 업데이트 비활성화로 신뢰할 수 없는 데이터 업데이트 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-32"
$ITEM_NAME = "DNS 서비스 구동 점검"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}
Write-Host ""

$finalResult = 'MANUAL'
$details = @()
$commandExecuted = '실행 없음: DNS 서비스 조회 전 중단'
try {
    $service = @(Invoke-CiipCommand { Get-Service -Name 'DN[S]' -ErrorAction Stop })
    if ($service.Count -eq 0 -or ($service.Count -eq 1 -and $service[0].Status -eq 'Stopped')) {
        $finalResult = 'GOOD'
        $details += if ($service.Count) { '- DNS 서비스: 중지' } else { '- DNS 서비스: 미설치' }
    } elseif ($service.Count -eq 1 -and $service[0].Status -eq 'Running') {
        $details += '- DNS 서비스: 실행 중'
        $os = Invoke-CiipCommand { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } -Fields Version,ProductType
        if (!$os.Version -or $os.ProductType -notin 2,3) { throw '서버 버전 확인 필요' }
        $version = [version]$os.Version
        $incomplete = $false
        $enabledCount = 0
        $knownUpdates = 0
        $primaryCount = 0
        $instances = @('.')
        $legacy = $version -lt [version]'6.2'
        if ($version.Major -ge 10) {
            try {
                $listed = @(Invoke-CiipCommand { Get-DnsServerVirtualizationInstance -ErrorAction Stop } | ForEach-Object { $_.VirtualizationInstance })
                if ($listed -notcontains '.') { $incomplete = $true }
                foreach ($name in $listed) {
                    if ([string]::IsNullOrWhiteSpace($name)) { $incomplete = $true }
                    elseif ($name -ne '.' -and $name -notin $instances) { $instances += $name }
                }
            } catch { $incomplete = $true; $details += '- DNS 가상 인스턴스 목록: 확인 불가' }
        }
        foreach ($instance in $instances) {
            try {
                if ($legacy) {
                    $zones = @(Invoke-CiipCommand { Get-CimInstance -Namespace root/MicrosoftDNS -ClassName MicrosoftDNS_Zone -ErrorAction Stop })
                } elseif ($instance -eq '.') {
                    $zones = @(Invoke-CiipCommand { Get-DnsServerZone -ErrorAction Stop })
                } else {
                    $zones = @(Invoke-CiipCommand { Get-DnsServerZone -VirtualizationInstance $instance -ErrorAction Stop } `
                        -Display "Get-DnsServerZone -VirtualizationInstance $(ConvertTo-CiipArgument $instance) -ErrorAction Stop")
                }
                foreach ($zone in $zones) {
                    $type = [string]$zone.ZoneType
                    if ($legacy -and $type -eq '0') {
                        if ($zone.DsIntegrated -isnot [bool]) {
                            $incomplete = $true
                            $details += "- 영역 $($zone.Name) 디렉터리 서비스 통합 여부: 확인 불가"
                            continue
                        }
                        if ($zone.DsIntegrated) { $type = 'Primary' }
                    }
                    if ($type -in 'Cache','Secondary','Stub','Forwarder','0','2','3','4') { continue }
                    $name = if ($legacy) { $zone.Name } else { $zone.ZoneName }
                    if (!$name -or $type -notin 'Primary','1') { $incomplete = $true; continue }
                    $primaryCount++
                    $update = if ($legacy) { [string]$zone.AllowUpdate } else { [string]$zone.DynamicUpdate }
                    $details += "- 인스턴스 $instance 영역 $name 동적 업데이트: $(if ($update) { $update } else { '확인 불가' })"
                    if ($update -in 'Secure','NonsecureAndSecure','1','2') { $enabledCount++; $knownUpdates++ }
                    elseif ($update -notin 'None','0') { $incomplete = $true }
                    else { $knownUpdates++ }
                }
            } catch { $incomplete = $true; $details += "- 인스턴스 $instance 영역: 확인 불가" }
        }
        if ($enabledCount) { $finalResult = 'VULNERABLE' }
        elseif ($primaryCount -and !$incomplete) { $finalResult = 'GOOD' }
        $details += "- 확인한 주 영역: $($primaryCount)개"
        if (!$incomplete) { $details += "- 업데이트 허용 영역: ${enabledCount}개" }
        elseif ($knownUpdates) { $details += "- 업데이트 허용 영역: ${enabledCount}개 (확인한 범위)" }
        else { $details += '- 업데이트 허용 영역: 확인 불가' }
        $details += "- 영역 조회: $(if ($incomplete) { '일부 확인 불가' } else { '완료' })"
    } else { $details += "- DNS 서비스 상태: 확인 불가 ($($service.Status))" }
} catch { $details += '- DNS 서비스 또는 운영체제: 확인 불가' }
switch ($finalResult) {
    'GOOD' { $status = '양호'; $summary = 'Windows DNS 서비스를 사용하지 않거나 확인한 모든 주 영역의 동적 업데이트가 꺼져 있습니다.' }
    'VULNERABLE' { $status = '취약'; $summary = '실행 중인 DNS 서버에서 동적 업데이트를 허용하는 주 영역을 확인했습니다.' }
    default { $status = '수동진단'; $summary = 'DNS 서비스 상태 및 각 인스턴스의 정방향·역방향 주 영역 동적 업데이트 설정을 확인하세요.' }
}
$commandOutput = $details -join "`n"

# Define guideline variables
$purpose = "DNS 동적 업데이트를 비활성화함으로 신뢰할 수 없는 원본으로부터 업데이트를 받아들이는 위험을 차단하기 위함"
$threat = "DNS 서버에서 동적 업데이트를 사용할 경우 악의적인 사용자에 의해 신뢰할 수 없는 데이터가 받아들여질 위험이 존재함"
$criteria_good = "DNS 서비스를 사용하지 않거나 동적 업데이트'없음(아니오)'으로 설정된 경우"
$criteria_bad = "서비스를 사용하며 동적 업데이트가 설정된 경우"
$remediation = "DNS 서비스의 동적 업데이트 비활성화 설정"

# Save results using lib
if ($version -ge [version]'6.2' -and $details -contains '- 인스턴스 . 영역: 확인 불가') {
    try {
        . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
        $commandOutput += (Get-CiipZoneNote AllowUpdate) -join ''
    } catch { $commandOutput += "`n- 참고 DNS 레지스트리 AllowUpdate: 확인 불가" }
}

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
