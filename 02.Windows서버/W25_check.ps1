# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-25
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : DNS Zone Transfer 설정
# @Description : DNS Zone Transfer 제한으로 DNS 정보 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-25"
$ITEM_NAME = "DNS Zone Transfer 설정"
$SEVERITY = "상"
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

$commandExecuted = '실행 없음: DNS 서비스 조회 전 중단'
$evidence = @()
$openTransfer = $false
$unknown = $false
try {
    $service = Invoke-CiipCommand { Get-Service -Name 'DN[S]' -ErrorAction Stop }
    if (-not $service -or $service.Status -eq 'Stopped') {
        $evidence += if ($service) { '- DNS 서비스: 중지' } else { '- DNS 서비스: 미설치' }
    } elseif ($service.Status -eq 'Running') {
        $evidence += '- DNS 서비스: 실행 중'
        try {
            Import-Module DnsServer -ErrorAction Stop
            Add-CiipCommandResult -Display 'Import-Module DnsServer -ErrorAction Stop' -Value $null
        } catch {
            Add-CiipCommandResult -Display 'Import-Module DnsServer -ErrorAction Stop' -Errors $_
            throw
        }
        $zones = @(Invoke-CiipCommand { Get-DnsServerZone -ErrorAction Stop })
        # 전송 정책 cmdlet이 없는 버전에서도 영역의 SecureSecondaries는 판정한다.
        $serverPolicies = @()
        $serverCount = '확인 불가'
        $hasPolicy = [bool](Get-Command Get-DnsServerZoneTransferPolicy -ErrorAction SilentlyContinue)
        if ($hasPolicy) {
            try {
                $serverPolicies = @(Invoke-CiipCommand { Get-DnsServerZoneTransferPolicy -ErrorAction Stop })
                $serverCount = "$($serverPolicies.Count)개"
                foreach ($rule in $serverPolicies) {
                    $evidence += "- 서버 전송 정책명: $(if ($rule.Name) { $rule.Name } elseif ($rule.PolicyName) { $rule.PolicyName } else { '확인 불가' })"
                }
            } catch {
                $unknown = $true
                $evidence += '- 서버 전송 정책: 확인 불가'
            }
        }
        foreach ($zone in $zones) {
            if ($zone.ZoneType -in @('Forwarder', 'Stub', 'Cache')) { continue }
            try {
                if (-not $zone.ZoneName -or $zone.ZoneType -notin @('Primary', 'Secondary')) {
                    throw '영역 종류 확인 필요'
                }
                $zoneArg = ConvertTo-CiipArgument $zone.ZoneName
                $detail = Invoke-CiipCommand { Get-DnsServerZone -Name $zone.ZoneName -ErrorAction Stop } `
                    -Display "Get-DnsServerZone -Name $zoneArg -ErrorAction Stop"
                $policies = @()
                $zoneCount = '확인 불가'
                if ($hasPolicy) {
                    try {
                        $policies = @(Invoke-CiipCommand { Get-DnsServerZoneTransferPolicy -ZoneName $zone.ZoneName -ErrorAction Stop } `
                            -Display "Get-DnsServerZoneTransferPolicy -ZoneName $zoneArg -ErrorAction Stop")
                        $zoneCount = "$($policies.Count)개"
                        foreach ($rule in $policies) {
                            $evidence += "- $($zone.ZoneName) 전송 정책명: $(if ($rule.Name) { $rule.Name } elseif ($rule.PolicyName) { $rule.PolicyName } else { '확인 불가' })"
                        }
                    } catch {
                        $unknown = $true
                        $evidence += "- $($zone.ZoneName) 전송 정책: 확인 불가"
                    }
                }
                $mode = [string]$detail.SecureSecondaries
                $evidence += "- $($zone.ZoneName) SecureSecondaries: $(if ($mode) { $mode } else { '값 없음' })"
                if ($serverPolicies.Count -or $policies.Count) {
                    $unknown = $true
                    $evidence += "- $($zone.ZoneName) 사용자 정의 전송 정책: 서버 $serverCount, 영역 $zoneCount"
                } elseif ($mode -eq 'TransferAnyServer') {
                    $openTransfer = $true
                } elseif ($mode -notin @('NoTransfer', 'TransferToZoneNameServer', 'TransferToSecureServers')) {
                    $unknown = $true
                }
            } catch {
                $unknown = $true
                $evidence += "- DNS 영역 설정: 확인 불가 ($($zone.ZoneName))"
            }
        }
        $evidence += "- 조회한 영역 수: $($zones.Count)"
        # 가상 인스턴스는 존재만 확인한다. cmdlet이 없는 버전은 기능 자체가 없다.
        if (Get-Command Get-DnsServerVirtualizationInstance -ErrorAction SilentlyContinue) {
            try {
                $instances = @(Invoke-CiipCommand { Get-DnsServerVirtualizationInstance -ErrorAction Stop } | Where-Object {
                    $_ -and $_.VirtualizationInstance -notin '.','default' -and $_.Name -notin '.','default'
                })
                if ($instances.Count) {
                    $unknown = $true
                    $evidence += "- 미점검 DNS 가상 인스턴스: $($instances.Count)개"
                    foreach ($instance in $instances) {
                        $evidence += "- 미점검 인스턴스명: $(if ($instance.VirtualizationInstance) { $instance.VirtualizationInstance } elseif ($instance.Name) { $instance.Name } else { '확인 불가' })"
                    }
                }
            } catch {
                $unknown = $true
                $evidence += '- DNS 가상 인스턴스: 확인 불가'
            }
        }
    } else {
        throw "DNS 서비스 상태 확인 필요: $($service.Status)"
    }
} catch {
    $unknown = $true
    $evidence += '- DNS 구성: 확인 불가'
}
if ($openTransfer) {
    $finalResult = 'VULNERABLE'
    $summary = '모든 서버로 영역 전송을 허용하는 DNS 영역이 있습니다.'
    $status = '취약'
} elseif ($unknown) {
    $finalResult = 'MANUAL'
    $summary = 'DNS 서비스 및 영역 전송 정책을 확인하십시오.'
    $status = '수동진단'
} else {
    $finalResult = 'GOOD'
    $summary = 'DNS 서비스가 비활성이거나 제한 없이 전송을 허용하는 영역이 없습니다.'
    $status = '양호'
}
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = "DNSZoneTransfer 차단 설정을 적용하여 도메인 정보의 불법 외부 유출을 방지하기 위함"
$threat = "DNSZoneTransfer 차단 설정이 적용되지 않는 경우 DNS 서버에 저장된 도메인 정보를 승인된 DNS 서버가 아닌 외부로 유출 위험이 존재함"
$criteria_good = "아래 기준에 해당하는 경우 1.DNS 서비스가 비활성화인 경우 2. 영역 전송 허용을 하지 않는 경우 3. 특정 서버로만 설정이 되어 있는 경우"
$criteria_bad = "위 3개 기준 중 하나라도 해당하지 않는 경우"
$remediation = "불필요시 서비스 중지/사용 안 함 설정, 사용하는 경우 영역 전송을 특정 서버로 제한하거나'영역 전송 허용'에 체크 해제"

if ($service.Status -eq 'Running' -and $null -eq $zones) {
    try {
        . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
        $commandOutput += (Get-CiipZoneNote SecureSecondaries) -join ''
    } catch { $commandOutput += "`n- 참고 DNS 레지스트리 SecureSecondaries: 확인 불가" }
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
    -GuidelineRemediation $remediation

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
