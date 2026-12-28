# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-39
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 백신 프로그램 업데이트
# @Description : 백신 프로그램 최신 업데이트 유지로 신종 바이러스 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-39"
$ITEM_NAME = "백신 프로그램 업데이트"
$SEVERITY = "상"
$CATEGORY = "3.패치관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}
Write-Host ""

# 공급사가 점검 시점에 배포한 엔진과 보안 인텔리전스 버전을 입력한다.
$expectedEngine = $env:CIIP_DEFENDER_EXPECTED_ENGINE_VERSION
$expectedSignature = $env:CIIP_DEFENDER_EXPECTED_SIGNATURE_VERSION
$commandExecuted = 'Get-MpComputerStatus'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사용 중인 백신의 공급사 배포 버전 또는 망 격리 환경의 업데이트 절차를 확인하십시오.'
try {
    $av = Get-MpComputerStatus -ErrorAction Stop
    $engine = [string]$av.AMEngineVersion
    $signature = [string]$av.AntivirusSignatureVersion
    $out = "Defender mode=$($av.AMRunningMode), enabled=$($av.AntivirusEnabled), engine=$engine, signature=$signature"
    $versionPattern = '^\d+\.\d+\.\d+\.\d+$'
    if ($expectedEngine -match $versionPattern -and $expectedSignature -match $versionPattern) {
        $out += ", expected engine=$expectedEngine, expected signature=$expectedSignature"
        if ($av.AntivirusEnabled -eq $true -and $av.AMRunningMode -eq 'Normal' -and
            $engine -eq $expectedEngine -and $signature -eq $expectedSignature -and
            $engine -ne '0.0.0.0' -and $signature -ne '0.0.0.0') {
            $finalResult = 'GOOD'
            $status = '양호'
            $summary = '활성 Defender의 엔진과 보안 인텔리전스 버전이 입력된 공급사 최신 버전과 일치합니다.'
        }
    }
} catch {
    $out = "Defender 상태 확인 불가: $($_.Exception.Message)"
    $commandExecuted += '; Get-CimInstance -Namespace ''root/SecurityCenter2'' -ClassName AntiVirusProduct'
    try {
        $products = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop)
        $out += "; 등록 제품: " + (($products | ForEach-Object { $_.displayName }) -join ', ')
    } catch {
        $out += '; 등록 제품 목록 확인 불가'
    }
}

# Define guideline variables
$purpose = "백신 프로그램의 최신 업데이트 상태를 유지하기 위함"
$threat = "백신 프로그램이 지속적, 주기적으로 업데이트되지 않으면 계속되는 신종 바이러스의 출현으로 인한 시스템 공격 위험이 존재함"
$criteria_good = "바이러스 백신 프로그램의 최신 엔진 업데이트가 설치되어 있거나, 망 격리 환경의 경우 백신 업데이트를 위한 절차 및 적용 방법이 수립된 경우"
$criteria_bad = "바이러스 백신 프로그램의 최신 엔진 업데이트가 설치되어 있지 않거나, 망 격리 환경의 경우 백신 업데이트를 위한 절차 및 적용 방법이 수립되지 않은 경우"
$remediation = "백신 프로그램 환경 설정 메뉴를 통해 DB 및 엔진의 최신 업데이트를 하도록 설정"

# Save results using lib
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
