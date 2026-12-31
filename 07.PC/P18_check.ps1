

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-18
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 중
# @Title       : 원격 지원을 금지하도록 정책이 설정
# @Description : 원격 지원 기능에 대한 금지 정책 설정 확인을 통해 외부 접근 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-18"
$ITEM_NAME = "원격 지원을 금지하도록 정책이 설정"
$SEVERITY = "중"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check remote assistance policy (fAllowToGetHelp, fAllowUnsolicited)
try {
    $commandExecuted = '실행 없음: 레지스트리 조회 전 중단'
    $policyPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
    $actualPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance"
    $regNames = @("fAllowToGetHelp", "fAllowUnsolicited")
    $commandOutputLines = @()
    $enabledSettings = @()
    $disabledSettings = @()
    $missingSettings = @()
    $unexpectedSettings = @()
    $failedSettings = @()
    $leftoverOffer = $false

    foreach ($regName in $regNames) {
        $effectiveValue = $null
        $effectiveSource = $null

        try {
            foreach ($source in @(@('Policy', $policyPath), @('Actual', $actualPath))) {
                $key = $null
                $sourcePath = $source[1]
                $query = "Get-ItemProperty -Path $(ConvertTo-CiipArgument $source[1]) -ErrorAction Stop"
                try { $key = Invoke-CiipCommand { Get-ItemProperty -Path $source[1] -ErrorAction Stop } -Display $query }
                catch [System.Management.Automation.ItemNotFoundException] { }
                if ($null -ne $key -and $key.PSObject.Properties.Name -contains $regName) {
                    $effectiveValue = $key.$regName
                    $effectiveSource = if ($source[0] -eq 'Policy') { '그룹 정책' } else { '시스템 설정' }
                    break
                }
                if ($source[0] -eq 'Policy') {
                    $commandOutputLines += "- $regName 정책: 미설정 ($sourcePath)"
                }
            }
        } catch {
            # 조회 실패 시 다음 경로 값으로 대체하지 않음
            $failedSettings += $regName
            $commandOutputLines += "- ${regName}: 확인 불가 (조회 실패, $sourcePath)"
            continue
        }

        if ($null -eq $effectiveValue -and $regName -eq 'fAllowUnsolicited' -and !$effectiveSource) {
            # 원격 지원 제공은 정책을 구성하지 않으면 사용할 수 없다.
            $disabledSettings += $regName
            $commandOutputLines += "- ${regName}: 미설정 (구성하지 않으면 꺼짐, $sourcePath)"
        } elseif ($null -eq $effectiveValue) {
            $missingSettings += $regName
            $commandOutputLines += "- ${regName}: 미설정 ($sourcePath)"
        } else {
            $commandOutputLines += "- ${regName}: $effectiveValue ($effectiveSource) ($sourcePath)"
            if ($effectiveValue -isnot [int]) {
                $unexpectedSettings += "$regName='$effectiveValue'($($effectiveValue.GetType().Name))"
            } elseif ($effectiveValue -eq 0) {
                $disabledSettings += $regName
            } elseif ($effectiveValue -eq 1) {
                $enabledSettings += $regName
                # 정책 없이 시스템 설정에 남은 허용 값도 취약으로 본다.
                if ($regName -eq 'fAllowUnsolicited' -and $effectiveSource -ne '그룹 정책') { $leftoverOffer = $true }
            } else {
                $unexpectedSettings += "$regName=$effectiveValue"
            }
        }
    }

    if ($enabledSettings.Count -gt 0) {
        $finalResult = "VULNERABLE"
        $names = @{ fAllowToGetHelp = '원격 지원 요청'; fAllowUnsolicited = '원격 지원 제공' }
        $summary = "원격 지원 기능 허용 설정 감지: $(@($enabledSettings | ForEach-Object { "$($names[$_])($_)" }) -join ', ') = 1"
        if ('fAllowToGetHelp' -in $enabledSettings) {
            $summary += ". 원격 지원 제공을 사용 안 함으로 설정해도 원격 지원 요청은 꺼지지 않으므로 '요청된 원격 지원 구성' 정책도 사용 안 함으로 설정하세요."
        }
        if ($leftoverOffer) {
            $summary += ". 원격 지원 제공 정책은 설정되지 않았지만 시스템 설정에 허용 값이 남아 있습니다. '원격 지원 제공 구성' 정책을 사용 안 함으로 설정하세요."
        }
        $status = "취약"
    } elseif ($failedSettings.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "원격 지원 설정 조회 실패 ($($failedSettings -join ', ')): 수동 확인 필요"
        $status = "수동진단"
    } elseif ($unexpectedSettings.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "원격 지원 설정값이 예상 범위를 벗어남 ($($unexpectedSettings -join ', ')): 수동 확인 필요"
        $status = "수동진단"
    } elseif ($missingSettings.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "원격 지원 일부 설정값 없음 ($($missingSettings -join ', ')): 수동 확인 필요"
        $status = "수동진단"
    } else {
        $finalResult = "GOOD"
        $summary = "원격 지원 요청과 원격 지원 제공이 모두 꺼져 있음"
        $status = "양호"
    }

    $commandOutput = $commandOutputLines -join "`n"

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 원격 지원 정책: 확인 불가'
}

# 2. Define guideline variables
$purpose = '원격 지원 기능을 비활성화하여 비인가자가 원격에서 접근을 방지하기 위함'
$threat = '원격 지원 기능이 활성화되어 비인가자에게 원격에서의 접근이 허용될 경우, 시스템 제어 권한이 악용될 수 있는 위험이 존재함'
$criteria_good = '원격 지원이''사용 안 함''으로 설정된 경우'
$criteria_bad = '원격 지원이''사용''으로 설정된 경우'
$remediation = '원격 지원 서비스 비활성화'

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
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
