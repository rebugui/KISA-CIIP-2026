

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-10
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : 주기적인 보안 패치 및 벤더 권고 사항 적용하여 시스템 취약점 최소화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-10"
$ITEM_NAME = "주기적 보안 패치 및 벤더 권고 사항 적용"
$SEVERITY = "상"
$CATEGORY = "3.패치관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$ciipAllHotfixes = $null
try {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update"
    $command = '실행 없음: Windows 업데이트 조회 전 중단'
    $pendingQuery = "Get-ItemProperty -Path $(ConvertTo-CiipArgument $regPath) -ErrorAction SilentlyContinue -ErrorVariable auErrors"
    $commandDetails = @()

    $auErrors = @()
    $auOptions = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue -ErrorVariable auErrors
    Add-CiipCommandResult -Display $pendingQuery -Value $auOptions -Errors $auErrors
    $pendingQuery = $null
    $auFailures = @($auErrors | Where-Object {
        $_.FullyQualifiedErrorId -notmatch '^(PathNotFound|PropertyNotFound)(,|$)'
    })
    $auOptionsText = if ($auFailures.Count -gt 0) {
        '- AUOptions: 확인 불가 (조회 실패)'
    } elseif ($auErrors.Count -gt 0) {
        '- AUOptions: 미설정'
    } elseif ($null -ne $auOptions -and $null -ne $auOptions.AUOptions) {
        "- AUOptions: $($auOptions.AUOptions)"
    } else { '- AUOptions: 미설정' }
    $commandDetails += $auOptionsText

    $serviceErrors = @()
    $pendingQuery = 'Get-Service -Name wuauserv -ErrorAction SilentlyContinue -ErrorVariable serviceErrors'
    $wuService = Get-Service -Name wuauserv -ErrorAction SilentlyContinue -ErrorVariable serviceErrors
    Add-CiipCommandResult -Display $pendingQuery -Value $wuService -Errors $serviceErrors
    $pendingQuery = $null
    if ($serviceErrors.Count -gt 0) {
        $commandDetails += '- Windows Update 서비스: 확인 불가 (조회 실패)'
    } elseif ($null -ne $wuService) {
        $commandDetails += "- Windows Update 서비스: $($wuService.Status) (시작 유형 $($wuService.StartType))"
    } else {
        $commandDetails += '- Windows Update 서비스: 없음'
    }

    $hotfixErrors = @()
    $pendingQuery = 'Get-HotFix -ErrorAction SilentlyContinue -ErrorVariable hotfixErrors | Sort-Object InstalledOn -Descending | Select-Object -First 10'
    $ciipAllHotfixes = @(Get-HotFix -ErrorAction SilentlyContinue -ErrorVariable hotfixErrors | Sort-Object InstalledOn -Descending)
    $hotfixes = @($ciipAllHotfixes | Select-Object -First 10)
    Add-CiipCommandResult -Display $pendingQuery -Value $hotfixes -Errors $hotfixErrors -Fields HotFixID,InstalledOn,Description
    $pendingQuery = $null
    if ($hotfixErrors.Count -gt 0) {
        $commandDetails += '- 최근 핫픽스: 확인 불가 (조회 실패)'
    } elseif ($hotfixes.Count -gt 0) {
        if ($hotfixes.Count -lt $ciipAllHotfixes.Count) {
            $commandDetails += "- 조회한 핫픽스: $($ciipAllHotfixes.Count)건 (전체는 원본 출력)"
        }
        $commandDetails += "- 최근 핫픽스: $($hotfixes.Count)건 (최대 10건)"
        foreach ($hotfix in $hotfixes) {
            $installedOn = if ($hotfix.InstalledOn) { $hotfix.InstalledOn.ToString("yyyy-MM-dd") } else { "확인 불가" }
            $commandDetails += "- 핫픽스: $($hotfix.HotFixID) (설치일 $installedOn) $($hotfix.Description)"
        }
    } else {
        $commandDetails += '- 최근 핫픽스: 0건'
    }

    $finalResult = "MANUAL"
    $summary = "Windows Update 설정과 최신 패치 적용 여부를 확인하고 내부 관리 절차 문서와 이행 기록을 대조하세요."
    $status = "수동진단"
    $commandResult = $commandDetails -join "`n"
} catch {
    $finalResult = "MANUAL"
    $summary = "Windows Update 정보를 조회하지 못했습니다. 업데이트 설정과 이력을 확인하고 내부 관리 절차 문서와 이행 기록을 대조하세요."
    $status = "수동진단"
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandResult = ($commandDetails + '- Windows 업데이트: 확인 불가 (조회 실패)') -join "`n"
}

# 2. Define guideline variables
$purpose = '공개된 취약점을 통한 침해 사고 발생을 방지하기 위함'
$threat = 'HOT FIX 및 최신 보안 패치 적용을 시키지 않을 경우, 이미 공개된 취약점을 통하여 비인가자의 시스템 접근 및 관리자 권한 획득이 가능해지는 위험이 존재함'
$criteria_good = 'HOTFIX 설치 및 자동 업데이트 설정이 되어 있고 내부적으로 관리 절차를 수립하여 이행한 경우'
$criteria_bad = 'HOTFIX 설치되어 있지 않거나 내부적으로 관리 절차가 수립되지 않은 경우'
$remediation = 'WindowsUpdate 사이트에 접속하여 최신 패치 존재 여부 확인 및 패치 적용'

# 3. Save results using Save-DualResult
try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $commandResult += Get-CiipRegistryNote 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' @('AUOptions','NoAutoUpdate') 'WindowsUpdate AU 그룹 정책'
} catch { $commandResult += "`n- 참고 WindowsUpdate AU 그룹 정책: 확인 불가" }

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandResult += "`n" + (@(Get-CiipPcSupplement $ITEM_ID) -join "`n")
} catch { $commandResult += "`n- 참고 추가 조회: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandResult.Trim() `
    -CommandExecuted $command `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
