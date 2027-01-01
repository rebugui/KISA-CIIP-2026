# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-27
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 최신 Windows OS Build 버전 적용
# @Description : 최신 Windows OS Build 버전 적용으로 알려진 보안 취약점 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-27"
$ITEM_NAME = "최신 Windows OS Build 버전 적용"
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

# 1. Run diagnostic
# Supply the vendor's latest applicable build.revision for this product and servicing channel.
# Set CIIP_WINDOWS_UPDATE_PROCEDURE after reviewing the organization's documented process.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "해당 제품·서비스 채널의 최신 빌드와 기관 업데이트 적용 절차를 확인하십시오."
$procedure = $env:CIIP_WINDOWS_UPDATE_PROCEDURE
$baseline = $env:CIIP_WINDOWS_LATEST_BUILD
$commandExecuted = '실행 없음: 설치 빌드 조회 전 중단'
try {
    $info = Invoke-CiipCommand { Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop }
    $installed = "$($info.CurrentBuildNumber).$($info.UBR)"
    $commandOutput = "- 설치 빌드: $(if ($installed -match '^\d+\.\d+$') { $installed } else { '확인 불가' })"
    $stale = $false
    $current = $false
    if ($installed -match '^\d+\.\d+$' -and $baseline -match '^\d+\.\d+$') {
        $localVersion = [version]$installed
        $latestVersion = [version]$baseline
        if ($localVersion.Major -eq $latestVersion.Major) {
            $stale = $localVersion.Minor -lt $latestVersion.Minor
            $current = $localVersion -eq $latestVersion
        }
        $commandOutput += "`n- 검토 기준: $baseline"
    } elseif (!$baseline) {
        $commandOutput += "`n- 검토 기준: 미지정"
    } elseif ($baseline -notmatch '^\d+\.\d+$') {
        $commandOutput += "`n- 검토 기준: $baseline (비교 불가, 빌드.수정번호 형식 필요)"
    } else {
        $commandOutput += "`n- 검토 기준: $baseline (설치 빌드 확인 불가)"
    }
} catch {
    $commandOutput = '- 설치 빌드 또는 비교 기준: 확인 불가'
    if ($baseline) { $commandOutput += "`n- 검토 기준: $baseline (비교 불가)" }
}
if ($procedure -in 'ABSENT','ESTABLISHED') {
    $commandOutput += "`n- 업데이트 절차(담당자 진술): $(if ($procedure -eq 'ABSENT') { '미수립' } else { '수립' }) ($procedure)"
} elseif ($procedure) {
    $commandOutput += "`n- 업데이트 절차(담당자 진술): $procedure (형식 오류)"
}
if ($stale) {
    $finalResult = "VULNERABLE"
    $status = "취약"
    $summary = "설치된 빌드가 입력된 동일 제품 계열의 최신 기준보다 낮습니다. 기준 출처와 적용 범위도 대조하세요."
}


# 2. lib를 통한 결과 저장
$purpose = "시스템을 최신 버전으로 유지하여 새로운 위협 및 진행 중인 위협으로부터 중요 정보와 시스템을 보호하기 위함"
$threat = "보안 업데이트를 적용하지 않으면 시스템 및 응용 프로그램의 취약성으로 인해 권한 상승, 원격 코드 실행, 보안 기능 우회 등의 위험이 존재함"
$criteria_good = "최신 Build가 설치되어 있으며 적용 절차 및 방법이 수립된 경우"
$criteria_bad = "최신 Build가 설치되지 않거나, 적용 절차 및 방법이 수립되지 않은 경우"
$remediation = "설치에 따른 영향도 확인 후 최신 Build 설치(설치 후 시스템 재시작 필요)"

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
