

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-11
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 지원이 종료되지 않은 WindowsOSBuild 적용
# @Description : 최신 보안 패치 및 벤더 권고 사항 적용 및 Windows OS Build 버전 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-11"
$ITEM_NAME = "지원이 종료되지 않은 WindowsOSBuild 적용"
$SEVERITY = "상"
$CATEGORY = "3.패치관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
try {
    $command = 'Get-CimInstance Win32_OperatingSystem'
    $osRows = @(Invoke-CiipCommand { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } -Fields Caption,BuildNumber)
    $caption = "Unknown"
    $build = "Unknown"
    $buildKnown = $false
    if ($osRows.Count -eq 1 -and $null -ne $osRows[0]) {
        $os = $osRows[0]
        $caption = $os.Caption
        $rawBuild = $os.BuildNumber
        # Win32_OperatingSystem.BuildNumber is a decimal string; do not coerce null/bool.
        $numericBuild = $rawBuild -is [byte] -or $rawBuild -is [uint16] -or $rawBuild -is [uint32] -or $rawBuild -is [uint64] -or $rawBuild -is [sbyte] -or $rawBuild -is [int16] -or $rawBuild -is [int32] -or $rawBuild -is [int64]
        if (($rawBuild -is [string] -or $numericBuild) -and [string]$rawBuild -cmatch '^[0-9]+$') {
            $build = [string]$rawBuild
            $buildKnown = $true
        }
    }

    $versionErrors = @()
    $query = "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue -ErrorVariable versionErrors"
    try {
        $currentVersion = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue -ErrorVariable versionErrors
    } catch {
        Add-CiipCommandResult -Display $query -Errors $_
        throw
    }
    Add-CiipCommandResult -Display $query -Value $currentVersion -Errors $versionErrors
    $displayVersion = $currentVersion.DisplayVersion
    $releaseId = $currentVersion.ReleaseId
    $ubr = $currentVersion.UBR

    $numericRevision = $ubr -is [byte] -or $ubr -is [uint16] -or $ubr -is [uint32] -or $ubr -is [uint64] -or $ubr -is [sbyte] -or $ubr -is [int16] -or $ubr -is [int32] -or $ubr -is [int64]
    $revisionKnown = $versionErrors.Count -eq 0 -and $numericRevision -and $ubr -ge 0
    $localBuild = if ($buildKnown -and $revisionKnown) { "$build.$ubr" } else { "Unknown (base build: $build)" }

    $commandDetails = @()
    $commandDetails += "- 운영체제: $(if ($caption -and $caption -ne 'Unknown') { $caption } else { '확인 불가' })"
    $commandDetails += "- 기본 빌드: $(if ($buildKnown) { $build } else { '확인 불가' })"
    if ($displayVersion) { $commandDetails += "- DisplayVersion: $displayVersion" }
    if ($releaseId) { $commandDetails += "- ReleaseId: $releaseId" }
    if ($currentVersion.CurrentBuild) { $commandDetails += "- CurrentBuild: $($currentVersion.CurrentBuild)" }
    if ($revisionKnown) {
        $commandDetails += "- UBR: $ubr"
        if ($buildKnown) { $commandDetails += "- FullBuild: $localBuild" }
        else { $commandDetails += '- FullBuild: 확인 불가' }
    } else {
        $reason = if ($versionErrors.Count -gt 0) { '조회 실패' } else { '유효한 정수 값 없음' }
        $commandDetails += "- UBR: 확인 불가 ($reason)"
        $commandDetails += '- FullBuild: 확인 불가'
    }

    $finalResult = "MANUAL"
    $summary = "현재 OS 버전/빌드 수집 결과(미확인 UBR은 Unknown): 최신 보안 패치 적용 여부를 확인하고 내부 관리 절차 문서와 이행 기록을 대조하세요. (현재 빌드: $localBuild)"
    $status = "수동진단"
    $commandResult = $commandDetails -join "`n"
} catch {
    $finalResult = "MANUAL"
    $summary = "Windows 버전 정보를 조회하지 못했습니다. winver로 빌드와 최신 보안 패치 적용 여부를 확인하고 내부 관리 절차 문서와 이행 기록을 대조하세요."
    $status = "수동진단"
    $commandResult = '- Windows 빌드: 확인 불가 (조회 실패)'
}

# 2. Define guideline variables
$purpose = '최신 서비스 팩이 적용되어 있는지 점검하여 시스템 취약점을 이용한 공격(익스플로잇)에 대비가 되어 있는지 확인하기 위함'
$threat = '최신 서비스 팩이 적용되지 않았을 경우 비인가자의 시스템 취약점을 이용한 공격(익스플로잇)에 노출될 수 있는 위험이 존재함'
$criteria_good = '최신빌드가 적용되어 있고 내부적으로 관리 절차를 수립하여 이행한 경우'
$criteria_bad = '최신빌드가 적용되어 있지 않거나 내부적으로 관리 절차가 수립되지 않은 경우'
$remediation = 'WindowsUpdate 사이트에 접속하여 최신 서비스 팩 여부 확인 및 적용'

# 3. Save results using Save-DualResult
try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandResult += "`n" + (@(Get-CiipPcSupplement $ITEM_ID) -join "`n")
} catch { $commandResult += "`n- 참고 추가 조회: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandResult `
    -CommandExecuted $command `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
