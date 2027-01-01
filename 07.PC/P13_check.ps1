

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-13
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 바이러스 백신 프로그램 설치 및 주기적 업데이트
# @Description : 바이러스 백신 프로그램 설치 및 주기적 업데이트 상태 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-13"
$ITEM_NAME = "바이러스 백신 프로그램 설치 및 주기적 업데이트"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$details = @()
$primaryDelayed = $false
try {
    $rows = @(Invoke-CiipCommand { Get-MpComputerStatus -ErrorAction Stop } -Fields AMRunningMode,AntivirusEnabled,AntivirusSignatureVersion,AntivirusSignatureLastUpdated,AntivirusSignatureAge,DefenderSignaturesOutOfDate)
    if ($rows.Count -ne 1) { throw 'Defender 상태 응답이 하나가 아닙니다.' }
    $defender = $rows[0]
    $mode = $defender.AMRunningMode
    $enabled = $defender.AntivirusEnabled
    $delayed = $defender.DefenderSignaturesOutOfDate
    $details += "- Defender 실행 모드: $(if ($mode -is [string] -and $mode.Trim()) { Format-CiipValue $mode } else { '확인 불가' })"
    $details += "- Defender 백신 사용: $(if ($enabled -isnot [bool]) { '확인 불가' } elseif ($enabled) { '사용' } else { '사용 안 함' })"
    $details += "- Defender 서명 지연: $(if ($delayed -isnot [bool]) { '확인 불가' } elseif ($delayed) { '지연됨' } else { '지연 없음' })"
    $details += "- Defender 서명 버전: $(if ($defender.AntivirusSignatureVersion) { $defender.AntivirusSignatureVersion } else { '확인 불가' })"
    $details += "- Defender 서명 업데이트 일시: $(if ($defender.AntivirusSignatureLastUpdated) { Format-CiipValue $defender.AntivirusSignatureLastUpdated } else { '확인 불가' })"
    $primaryDelayed = $mode -is [string] -and $mode -eq 'Normal' -and
        $enabled -is [bool] -and $enabled -and $delayed -is [bool] -and $delayed
} catch {
    $details += '- Defender 서명 지연 및 업데이트 일시: 확인 불가 (조회 실패)'
}
try {
    $products = @(Invoke-CiipCommand { Get-WmiObject -Namespace 'root\SecurityCenter2' -Class AntiVirusProduct -ErrorAction Stop } -Fields displayName,productState,timestamp |
        Select-Object displayName, productState, timestamp)
    $details += "- SecurityCenter: $($products.Count)개"
    foreach ($product in $products) { $details += "- 등록 백신: $($product.displayName)" }
} catch {
    $details += '- SecurityCenter: 확인 불가'
}

# 로컬 설치 버전과 등록 시각만으로 공급사의 최신 배포 버전을 확정할 수 없다.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "각 백신의 설치·서명 버전을 해당 제품의 최신 업데이트 확인 결과와 대조하세요. 자동 업데이트 설정 및 확인 일시를 기록하세요."
if ($primaryDelayed) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '주 백신인 Microsoft Defender가 서명 업데이트 지연을 보고했습니다.'
}
$commandOutput = $details -join "`n"

# 2. Define guideline variables
$purpose = '시스템의 백신 설치 여부와 설치된 백신이 주기적으로 업데이트가 되는지 점검하여 악성 코드(바이러스, 웜, 랜섬웨어, 스파이웨어 등)감염에 대해 대비를 하고 있는지 확인하기 위함'
$threat = '백신이 설치되지 않았거나, 백신이 설치되었어도 주기적으로 최신 업데이트가 이루어지지 않았을 경우 악성 코드(바이러스, 웜, 랜섬웨어, 스파이웨어 등)의 감염이 발생하여 시스템의 중요한 파일이나 폴더의 유출 및 삭제가 발생할 위험이 존재함'
$criteria_good = '백신이 설치되어 있고, 최신 업데이트가 적용된 경우'
$criteria_bad = '백신이 설치되어 있지 않거나, 최신 업데이트가 적용되지 않은 경우'
$remediation = '바이러스 백신 설치 및 최신 업데이트 적용'

# 3. Save results using Save-DualResult
try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $ciipV3Scope = Get-CiipV3NoteScope $products '9.0'
    if ($ciipV3Scope) {
        $commandOutput += "`n- 참고 V3IS90: $ciipV3Scope"
        $commandOutput += Get-CiipRegistryNote 'HKLM:\SOFTWARE\AhnLab\V3IS90\Option\UPDATE' `
            @('autoupdateuse','autoupdateperiod') 'V3IS90 자동 업데이트 저장값 (최신 여부 미확인)'
    }
    if ($products.displayName -match 'ALYac|알약') {
        $commandOutput += (Get-CiipAlyacNote dbUpdateDate) -join ''
    }
} catch { $commandOutput += "`n- 참고 백신 업데이트 저장값: 확인 불가" }

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipPcSupplement $ITEM_ID) -join "`n")
} catch { $commandOutput += "`n- 참고 추가 조회: 확인 불가" }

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
