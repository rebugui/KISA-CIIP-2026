

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-15
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : OS에서 제공하는 침입 차단 기능 활성화
# @Description : OS에서 제공하는 침입 차단 기능이 활성화되어 있는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-15"
$ITEM_NAME = "OS에서 제공하는 침입 차단 기능 활성화"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
try {
    # Windows 방화벽 확인
    $command = '실행 없음: 방화벽 조회 전 중단'
    $pendingQuery = 'Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue -ErrorVariable profileError'
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue -ErrorVariable profileError)
    Add-CiipCommandResult -Display $pendingQuery -Value $profiles -Errors $profileError -Fields Name,Enabled
    $pendingQuery = $null

    $windowsFirewallEnabled = $false
    $profileOff = $false
    $profileUnknown = ($profiles.Count -ne 3)
    foreach ($name in 'Domain','Private','Public') {
        if (@($profiles | Where-Object { $_.Name -eq $name }).Count -ne 1) { $profileUnknown = $true }
    }
    if ($profiles.Count -gt 0) {
        foreach ($profile in $profiles) {
            $enabled = [string]$profile.Enabled
            if ($enabled -eq 'False') { $profileOff = $true }
            elseif ($enabled -ne 'True') { $profileUnknown = $true }
        }
        if (-not $profileOff -and -not $profileUnknown -and -not $profileError) {
            $windowsFirewallEnabled = $true
        }
    }

    # 제3자 방화벽 확인
    $pendingQuery = 'Get-WmiObject -Namespace "root\SecurityCenter2" -Class "FirewallProduct" -ErrorAction SilentlyContinue -ErrorVariable thirdPartyError'
    $thirdPartyFirewall = Get-WmiObject -Namespace "root\SecurityCenter2" -Class "FirewallProduct" -ErrorAction SilentlyContinue -ErrorVariable thirdPartyError
    Add-CiipCommandResult -Display $pendingQuery -Value $thirdPartyFirewall -Errors $thirdPartyError -Fields displayName,productState
    $pendingQuery = $null
    $thirdPartyFirewallActive = $false
    $disabledProducts = @()
    $thirdPartyDetails = ""
    $unconfirmedFirewalls = @()

    if ($null -ne $thirdPartyFirewall) {
        foreach ($fw in $thirdPartyFirewall) {
            $fwName = $fw.displayName
            $stateVal = $fw.productState
            # productState의 상태 니블(0xF000): 0x1000 = 켜짐, 0x0000 = 꺼짐
            $stateNibble = if ($stateVal -is [int] -or $stateVal -is [uint32] -or $stateVal -is [long]) { $stateVal -band 0xF000 } else { $null }
            if ($stateNibble -eq 0x1000) {
                $thirdPartyFirewallActive = $true
                $thirdPartyDetails = "$fwName 활성화"
            } elseif ($stateNibble -eq 0) {
                $disabledProducts += $(if ($fwName) { $fwName } else { '이름 미확인 제품' })
            } elseif ($null -ne $fwName) {
                # 설치만 확인되고 활성 여부는 확인되지 않음
                $unconfirmedFirewalls += "$fwName (productState=$stateVal)"
            }
        }
    }

    if ($windowsFirewallEnabled) {
        $finalResult = "GOOD"
        $summary = "Windows 방화벽 활성화됨 (모든 프로필)"
        $status = "양호"
    } elseif ($thirdPartyFirewallActive) {
        $finalResult = "GOOD"
        $summary = "제3자 방화벽 활성화됨: $thirdPartyDetails"
        $status = "양호"
    } elseif ($unconfirmedFirewalls.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "제3자 방화벽의 활성 여부를 확인할 수 없음: $($unconfirmedFirewalls -join ', ')"
        $status = "수동진단"
    } elseif ($thirdPartyError) {
        $finalResult = "MANUAL"
        $summary = "제3자 방화벽 등록 정보를 조회하지 못했습니다. Windows 설정과 별도로 실제 제품 상태를 확인하세요."
        $status = "수동진단"
    } elseif (($profileError -or $profileUnknown) -and -not $profileOff) {
        $finalResult = "MANUAL"
        $summary = "Windows 방화벽 프로필을 조회할 수 없어 활성 여부 확인 필요"
        $status = "수동진단"
    } else {
        $finalResult = "VULNERABLE"
        if ($null -ne $thirdPartyFirewall) {
            $summary = "Windows 방화벽에 비활성 프로필이 있고 등록된 제3자 방화벽의 활성 상태가 확인되지 않았습니다."
            if ($disabledProducts.Count -eq @($thirdPartyFirewall).Count) {
                $summary = "Windows 방화벽에 비활성 프로필이 있고 제3자 방화벽도 비활성으로 표시됩니다: $($disabledProducts -join ', ')"
            }
        } else {
            $summary = "방화벽이 비활성화됨 (Windows 및 제3자 방화벽 모두)"
        }
        $status = "취약"
    }

    $details = @(if ($profileError) { '- 방화벽 프로필 수: 확인 불가 (조회 실패)' } else { "- 방화벽 프로필 수: $($profiles.Count)" })
    foreach ($profile in $profiles) {
        $state = switch ([string]$profile.Enabled) {
            'True' { '활성' }
            'False' { '비활성' }
            default { '확인 불가' }
        }
        $details += "- $(if ($profile.Name) { $profile.Name } else { '이름 미확인 프로필' }): $state"
    }
    if ($profileError -or $profileUnknown) { $details += '- 전체 프로필 상태: 확인 불가' }
    if ($thirdPartyError) { $details += '- 제3자 방화벽 목록: 확인 불가 (조회 실패)' }
    elseif ($null -eq $thirdPartyFirewall) { $details += '- 제3자 방화벽 등록: 없음' }
    foreach ($fw in $thirdPartyFirewall) {
        $details += "- 제3자 방화벽: $(if ([string]::IsNullOrWhiteSpace($fw.displayName)) { "(이름 없음)" } else { $fw.displayName }) (productState: $(if ($null -eq $fw.productState) { '확인 불가' } else { $fw.productState }))"
    }
    if ($thirdPartyFirewallActive) { $details += "- 제3자 방화벽 등록 상태: $thirdPartyDetails" }
    $commandOutput = $details -join "`n"
} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- 방화벽 상태: 확인 불가 (조회 실패)'
}

# 2. Define guideline variables
$purpose = '방화벽 기능 활성화 여부를 점검하여 시스템에서 외부 망의 비인가 접근 및 외부 망으로 통신을 시도하는 프로그램에 대해 통제하고 있는지 확인하기 위함'
$threat = '방화벽 기능이 비활성화되어 있으면, 외부 및 내부의 접근 통제가 되지 않아 유해 정보가 유입되거나 시스템 사용자의 파일이나 폴더가 외부로 유출될 위험이 존재함'
$criteria_good = 'Windows 방화벽''사용''으로 설정된 경우 또는 유·무료 기타 방화벽을 사용한 경우'
$criteria_bad = 'Windows 방화벽''사용 안 함''으로 설정된 경우 또는 유·무료 기타 방화벽을 사용하지 않은 경우'
$remediation = 'Windows 방화벽''사용''으로 설정 또는 유·무료 기타 방화벽을 사용'

# 3. Save results using Save-DualResult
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
    -CommandExecuted $command `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
