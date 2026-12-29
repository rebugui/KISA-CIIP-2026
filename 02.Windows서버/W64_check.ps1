# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-64
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 윈도우 방화벽 설정
# @Description : Windows 방화벽 활성화로 비인가 접근 및 정보 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-64"
$ITEM_NAME = "윈도우 방화벽 설정"
$SEVERITY = "중"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Inspect the effective profiles, including applied Group Policy.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "Domain, Private, Public 프로필별 실효 방화벽 설정을 확인하십시오."
$commandExecuted = '실행 없음: 방화벽 프로필 조회 전 중단'
try {
    $profiles = @(Invoke-CiipCommand { Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop } -Fields Name,Enabled)
    $details = @("- ActiveStore 방화벽 프로필: $($profiles.Count)개")

    $enabledCount = 0
    $disabled = @()
    foreach ($name in 'Domain','Private','Public') {
        $matchesForName = @($profiles | Where-Object { $_.Name -eq $name })
        if ($matchesForName.Count -ne 1) {
            $details += "- ${name}: 확인 불가 (프로필 $($matchesForName.Count)개)"
            continue
        }
        switch ([string]$matchesForName[0].Enabled) {
            'True'  { $enabledCount++; $details += "- ${name}: 활성" }
            'False' { $disabled += $name; $details += "- ${name}: 비활성" }
            default { $details += "- ${name}: 확인 불가 (설정값 없음 또는 형식 오류)" }
        }
    }
    $commandOutput = $details -join "`n"
    if ($disabled.Count) {
        $finalResult = "VULNERABLE"
        $summary = "실효 방화벽 설정이 비활성인 프로필: $($disabled -join ', ')"
        $status = "취약"
    } elseif ($enabledCount -eq 3 -and $profiles.Count -eq 3) {
        $finalResult = "GOOD"
        $summary = "Windows 방화벽이 세 프로필에서 모두 활성화되어 있습니다."
        $status = "양호"
    }
} catch {
    $commandOutput = '- ActiveStore 방화벽 프로필: 확인 불가 (조회 실패)'
}

# 2. lib를 통한 결과 저장
$purpose = "방화벽 기능 활성화 여부를 점검하여 시스템에서 외부 망의 비인가 접근 및 외부 망으로 통신을 시도하는 프로그램에 대해 통제하고 있는지 확인하기 위함"
$threat = "방화벽 기능이 비활성화되어 있으면, 외부 및 내부의 접근 통제가 되지 않아 유해 정보가 유입되거나 시스템 사용자의 파일이나 폴더가 외부로 유출될 위험이 존재함"
$criteria_good = "Windows 방화벽'사용'으로 설정된 경우"
$criteria_bad = "Windows 방화벽'사용 안 함'으로 설정된 경우"
$remediation = "Windows 방화벽'사용'으로 설정"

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
