# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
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
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check antivirus software installation
try {
    $avQueryError = @()
    $commandExecuted = "Get-WmiObject -Namespace 'root/SecurityCenter2' -Class 'AntiVirusProduct' -ErrorAction SilentlyContinue -ErrorVariable avQueryError"
    try {
        $avProducts = @(Get-WmiObject -Namespace 'root/SecurityCenter2' -Class 'AntiVirusProduct' -ErrorAction SilentlyContinue -ErrorVariable avQueryError)
    } catch {
        $avProducts = @()
        $avQueryError = @($_)
    }
    Add-CiipCommandResult -Display $commandExecuted -Value $avProducts -Errors $avQueryError -Fields displayName
    $detectionDetails = @()
    $registrations = @($avProducts | Where-Object {
        $null -ne $_ -and $_.displayName -is [string] -and ![string]::IsNullOrWhiteSpace($_.displayName)
    })
    foreach ($av in $registrations) {
        $detectionDetails += "- WMI AntiVirusProduct 등록: $($av.displayName)"
    }
    if ($registrations.Count -gt 0 -and $registrations.Count -eq $avProducts.Count -and !$avQueryError) {
        $finalResult = "GOOD"
        $summary = "SecurityCenter2에 바이러스 백신 제품 등록이 확인됨 (실행·최신 상태는 별도 확인)"
        $status = "양호"
    } else {
        if ($avQueryError) {
            $detectionDetails += '- SecurityCenter2: 조회 실패'
        } elseif ($avProducts.Count -eq 0) {
            $detectionDetails += '- SecurityCenter2: 등록 0개'
        }
        if ($registrations.Count -ne $avProducts.Count) {
            $detectionDetails += '- 백신 등록 행의 제품명 또는 반환 형식: 확인 불가'
        }
        # Service names are inventory candidates, not proof of product installation.
        try {
            $avServices = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop } | Where-Object {
                $_.Name -like '*anti*' -or
                $_.Name -like '*virus*' -or
                $_.DisplayName -like '*anti*' -or
                $_.DisplayName -like '*virus*'
            })
            foreach ($svc in $avServices) {
                $detectionDetails += "- 백신 후보 서비스: $($svc.Name) - $($svc.DisplayName) (상태 $($svc.Status))"
            }
        } catch {
            $detectionDetails += '- 백신 후보 서비스: 확인 불가 (조회 실패)'
        }
        $finalResult = "MANUAL"
        $summary = "백신 설치를 확정할 수 없어 제품 공급자의 설치·등록 증적을 대조해야 합니다. 서비스 이름이나 중지 상태만으로 설치·미설치를 확정하지 않습니다."
        $status = "수동진단"
        try {
            $rows = @(Invoke-CiipCommand { Get-MpComputerStatus -ErrorAction Stop } -Fields AMEngineVersion,AntivirusSignatureVersion)
            $engine = $null
            $signature = $null
            if ($rows.Count -eq 1 -and
                [version]::TryParse([string]$rows[0].AMEngineVersion, [ref]$engine) -and
                [version]::TryParse([string]$rows[0].AntivirusSignatureVersion, [ref]$signature) -and
                $engine -gt [version]'0.0.0.0' -and $signature -gt [version]'0.0.0.0') {
                $detectionDetails += "- Defender 엔진 버전: $engine"
                $detectionDetails += "- Defender 서명 버전: $signature"
                $finalResult = "GOOD"
                $summary = "엔진과 서명 버전으로 Microsoft Defender 백신 설치를 확인했습니다."
                $status = "양호"
            } else {
                $detectionDetails += '- Defender 설치: 확인 불가 (엔진·서명 버전 응답 불완전)'
            }
        } catch {
            $detectionDetails += '- Defender 설치: 확인 불가 (상태 조회 실패)'
        }
    }
    $commandOutput = $detectionDetails -join "`n"


} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 백신 등록 또는 서비스 정보: 확인 불가'
}

# Define guideline variables
$purpose = "적절한 백신 프로그램을 설치하여 바이러스 감염 여부 진단, 치료 및 파일 보호를 통해 보안 사고를 예방하기 위함"
$threat = "백신 프로그램이 설치되지 않으면 웜, 트로이 목마 등의 악성 바이러스로 인한 시스템 피해 위험이 존재함"
$criteria_good = "바이러스 백신 프로그램이 설치된 경우"
$criteria_bad = "바이러스 백신 프로그램이 설치되어 있지 않은 경우"
$remediation = "백신 프로그램 설치"

# Save results using lib
try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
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
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
