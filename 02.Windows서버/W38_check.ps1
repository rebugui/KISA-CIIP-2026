# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-38
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 주기적 보안패치 및 벤더 권고사항 적용으로 시스템 취약성 제거
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-38"
$ITEM_NAME = "주기적 보안 패치 및 벤더 권고 사항 적용"
$SEVERITY = "상"
$CATEGORY = "3.패치관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# A hotfix inventory provides installation evidence. Policy and review records require separate evidence.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "패치 절차 문서와 주기별 벤더 권고 검토·설치 기록을 대조하세요."
try {
    $hotFixes = @(Invoke-CiipCommand { Get-HotFix -ErrorAction Stop } -Fields HotFixID,Description,InstalledOn | Sort-Object InstalledOn -Descending)
    $out = "- 조회한 핫픽스: $($hotFixes.Count)건"
    if ($hotFixes.Count -gt 5) { $out += ' (최근 5건만 표시, 전체는 원본 출력)' }
    foreach ($hotfix in ($hotFixes | Select-Object -First 5)) {
        $installedOn = if ($hotfix.InstalledOn) { Format-CiipValue $hotfix.InstalledOn } else { '확인 불가' }
        $out += "`n- $($hotfix.HotFixID) 설치일: $installedOn"
    }
} catch {
    $out = '- 핫픽스 목록: 확인 불가'
}

# Define guideline variables
$purpose = "최신 보안 패치를 설치하여 시스템 및 응용 프로그램의 취약성을 제거하기 위함"
$threat = "최신 보안 패치가 즉시 적용되지 않으면 알려진 취약성으로 인한 시스템 공격 위험이 존재함"
$criteria_good = "패치 절차를 수립하여 주기적으로 패치를 확인 및 설치하는 경우"
$criteria_bad = "패치 절차가 수립되어 있지 않거나 주기적으로 패치를 설치하지 않는 경우"
$remediation = "주기적인 보안 패치 확인 및 설치 적용"

# Save results using lib
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted '실행 없음: 핫픽스 조회 전 중단' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
