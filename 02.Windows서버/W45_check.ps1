# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-45
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 백신 프로그램 설치
# @Description : 백신 프로그램 설치로 바이러스 감염 및 악성코드 실행 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-45"
$ITEM_NAME = "백신 프로그램 설치"
$SEVERITY = "상"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check antivirus software installation
try {
    $avProducts = Get-WmiObject -Namespace 'root/SecurityCenter2' -Class 'AntiVirusProduct' -ErrorAction SilentlyContinue -ErrorVariable avQueryError
    $detectionDetails = @()

    if ($avProducts) {
        foreach ($av in $avProducts) {
            $detectionDetails += "WMI AntiVirusProduct: $($av.displayName)"
        }

        $finalResult = "GOOD"
        $summary = "바이러스 백신 프로그램이 설치됨"
        $status = "양호"
        $commandOutput = $detectionDetails -join "`n"
    } else {
        # Check for antivirus-related services
        $avServices = Get-Service | Where-Object {
            $_.Name -like '*anti*' -or
            $_.Name -like '*virus*' -or
            $_.DisplayName -like '*anti*' -or
            $_.DisplayName -like '*virus*'
        } -ErrorAction SilentlyContinue

        if ($avServices) {
            foreach ($svc in $avServices) {
                $detectionDetails += "Service: $($svc.Name) - $($svc.DisplayName)"
            }

            if ($avServices | Where-Object { "$($_.Name) $($_.DisplayName)" -match 'anti[- ]?virus|anti[- ]?malware|virusscan|antivir' }) {
                $finalResult = "GOOD"
                $summary = "바이러스 백신 프로그램이 설치됨 (서비스 감지)"
                $status = "양호"
            } else {
                $finalResult = "MANUAL"
                $summary = "이름 일부만 일치하는 서비스가 있어 백신인지 확인 필요"
                $status = "수동진단"
            }
            $commandOutput = $detectionDetails -join "`n"
        } elseif ($avQueryError) {
            $finalResult = "MANUAL"
            $summary = "백신 등록 정보를 조회할 수 없어 설치 여부 확인 필요"
            $status = "수동진단"
            $commandOutput = "SecurityCenter2 조회 실패: $($avQueryError[0])"
        } else {
            $finalResult = "VULNERABLE"
            $summary = "바이러스 백신 프로그램이 설치되어 있지 않음"
            $status = "취약"
            $commandOutput = "백신 프로그램을 찾을 수 없음 (WMI 및 서비스 검색)"
        }
    }

    $commandExecuted = "Get-WmiObject -Namespace 'root/SecurityCenter2' -Class 'AntiVirusProduct'; Get-Service | Where-Object { `$_.Name -like '*anti*' -or `$_.Name -like '*virus*' }"

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandExecuted = "Get-WmiObject -Namespace 'root/SecurityCenter2' -Class 'AntiVirusProduct'; Get-Service | Where-Object { `$_.Name -like '*anti*' -or `$_.Name -like '*virus*' }"
    $commandOutput = "진단 실패: $_"
}

# Define guideline variables
$purpose = "적절한 백신 프로그램을 설치하여 바이러스 감염 여부 진단, 치료 및 파일 보호를 통해 보안 사고를 예방하기 위함"
$threat = "백신 프로그램이 설치되지 않으면 웜, 트로이 목마 등의 악성 바이러스로 인한 시스템 피해 위험이 존재함"
$criteria_good = "바이러스 백신 프로그램이 설치된 경우"
$criteria_bad = "바이러스 백신 프로그램이 설치되어 있지 않은 경우"
$remediation = "백신 프로그램 설치"

# Save results using lib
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

exit 0
