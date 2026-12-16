

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-04-20
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-13
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 바이러스백신프로그램설치및주기적업데이트
# @Description : 바이러스 백신 프로그램 설치 및 주기적 업데이트 상태 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")

# Parameters
$ITEM_ID = "PC-13"
$ITEM_NAME = "바이러스백신프로그램설치및주기적업데이트"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$evidence = [ordered]@{}
try {
    $defender = Get-MpComputerStatus -ErrorAction Stop
    $evidence.Defender = $defender | Select-Object AntivirusEnabled, AntivirusSignatureVersion,
        AntivirusSignatureLastUpdated, AntivirusSignatureAge, DefenderSignaturesOutOfDate
} catch {
    $evidence.DefenderError = $_.Exception.Message
}
try {
    $evidence.SecurityCenter = @(Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiVirusProduct -ErrorAction Stop |
        Select-Object displayName, productState, timestamp)
} catch {
    $evidence.SecurityCenterError = $_.Exception.Message
}

# 로컬 설치 버전과 등록 시각만으로 공급사의 최신 배포 버전을 확정할 수 없다.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "각 백신의 설치·서명 버전을 해당 제품의 최신 업데이트 확인 결과와 대조하세요. 자동 업데이트 설정 및 확인 일시를 기록하세요."
$commandOutput = $evidence | ConvertTo-Json -Depth 4 -Compress

# 2. Define guideline variables
$purpose = '시스템의 백신 설치 여부와 설치된 백신이 주기적으로 업데이트가 되는지 점검하여 악성 코드(바이러스, 웜, 랜섬웨어, 스파이웨어 등)감염에 대해 대비를 하고 있는지 확인하기 위함'
$threat = '백신이 설치되지 않았거나, 백신이 설치되었어도 주기적으로 최신 업데이트가 이루어지지 않았을 경우 악성 코드(바이러스, 웜, 랜섬웨어, 스파이웨어 등)의 감염이 발생하여 시스템의 중요한 파일이나 폴더의 유출 및 삭제가 발생할 위험이 존재함'
$criteria_good = '백신이 설치되어 있고, 최신 업데이트가 적용된 경우'
$criteria_bad = '백신이 설치되어 있지 않거나, 최신 업데이트가 적용되지 않은 경우'
$remediation = '바이러스 백신 설치 및 최신 업데이트 적용'

# 3. Save results using Save-DualResult
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted 'Get-MpComputerStatus; Get-WmiObject -Namespace root\SecurityCenter2 -Class AntiVirusProduct' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
