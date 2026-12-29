

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-05
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 항목의 불필요한 서비스 제거
# @Description : 시스템에서 불필요한 서비스를 제거하여 공격면을 축소
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-05"
$ITEM_NAME = "항목의 불필요한 서비스 제거"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = 'Get-Service -ErrorAction Stop'
$commandOutput = ""
try {
    $inventory = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop })
    if (!$inventory.Count) { throw '서비스 목록이 비어 있습니다.' }
    $listed = @(
        'Alerter', 'wuauserv', 'ClipSrv', 'Browser', 'CryptSvc', 'Dhcp',
        'TrkWks', 'TrkSvr', 'Dnscache', 'ERSvc', 'WerSvc', 'hidserv',
        'ImapiService', 'Irmon', 'Messenger', 'mnmsrvc', 'WmdmPmSN',
        'Spooler', 'RemoteRegistry', 'simptcp', 'upnphost', 'WZCSVC'
    )
    $review = @()
    $details = foreach ($service in $inventory) {
        if (!$service.Name -or !$service.Status) { throw '서비스 이름 또는 상태를 확인할 수 없습니다.' }
        if ($service.Name -in $listed) {
            if ($service.Status -ne 'Stopped') { $review += $service.Name }
            "- $($service.Name): $($service.Status)"
        }
    }
    $commandOutput = "- 조회한 서비스 수: $($inventory.Count)`n" + $(if ($details) { $details -join "`n" } else { '- 가이드 목록에 해당하는 서비스: 없음' })
    if ($review.Count) {
        $finalResult = "MANUAL"
        $summary = "가이드 목록에서 중지되지 않은 서비스의 업무상 필요 여부를 확인하세요: $($review -join ', ')"
        $status = "수동진단"
    } else {
        $finalResult = "GOOD"
        $summary = "가이드 목록에 해당하는 서비스가 중지되었거나 설치되지 않음"
        $status = "양호"
    }
} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 서비스 목록 또는 상태: 확인 불가'
}

# 2. 결과 저장
$purpose = '사용하지 않는 서비스나 기본으로 설치된 서비스들을 제거하여 시스템 자원의 낭비를 막고 해당 서비스 포트를 통한 침입을 방지하기 위함'
$threat = '실질적 사용하지 않는 서비스들이 실행되어 시스템에 과부하가 발생하는 위험이 존재함 불필요한 서비스의 경우 사용자가 알지도 못한 서비스들이 실행되고 있는 경우가 대부분, 이 경우 해당 서비스가 이미 취약한 버전의 서비스인지도 인지하지 못하고 사용하는 위험이 존재함'
$criteria_good = '일반적으로 불필요한 서비스(아래 목록 참조)가 중지된 경우'
$criteria_bad = '일반적으로 불필요한 서비스(아래 목록 참조)가 중지되지 않은 경우'
$remediation = '불필요한 서비스 중지 설정'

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
