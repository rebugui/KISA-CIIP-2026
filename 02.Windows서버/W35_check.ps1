# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : W-35
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 불필요한ODBC/OLE-DB데이터소스와드라이브제거
# @Description : 불필요한 ODBC/OLE-DB 데이터 소스 제거로 비인가 데이터베이스 접속 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-35"
$ITEM_NAME = "불필요한ODBC/OLE-DB데이터소스와드라이브제거"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\lib"
. "${LIB_DIR}\result_manager.ps1"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}
Write-Host ""

$commandExecuted = 'Get-OdbcDsn -DsnType System 및 Get-OdbcDriver (운영체제가 지원하는 각 비트수)'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '시스템 DSN의 실제 사용 여부를 확인하십시오.'
try {
    $platforms = @('32-bit')
    if ([Environment]::Is64BitOperatingSystem) { $platforms += '64-bit' }
    $count = 0
    $details = foreach ($platform in $platforms) {
        $sources = @(Get-OdbcDsn -DsnType System -Platform $platform -ErrorAction Stop)
        $drivers = @(Get-OdbcDriver -Platform $platform -ErrorAction Stop)
        $count += $sources.Count
        "$platform 시스템 DSN $($sources.Count)개: $($sources.Name -join ', ') / 등록 드라이버 $($drivers.Count)개"
    }
    $commandOutput = $details -join [Environment]::NewLine
    if ($count -eq 0 -or $env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW -eq 'ALL_IN_USE') {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = if ($count -eq 0) { '등록된 시스템 DSN이 없습니다.' } else { '기관 검토에서 등록된 모든 시스템 DSN의 사용을 확인했습니다.' }
    } elseif ($env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW -eq 'UNUSED_FOUND') {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '기관 검토에서 사용하지 않는 시스템 DSN이 확인됐습니다.'
    }
} catch {
    $commandOutput = "ODBC 시스템 목록 조회 실패: $_"
}

# Define guideline variables
$purpose = "불필요한 데이터 소스 및 드라이버를 ODBC 데이터 소스 관리자 도구를 이용해 제거하여 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
$threat = "불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자에 의한 데이터베이스 접속 및 자료 유출이 존재함"
$criteria_good = "시스템 DSN 부분의 데이터 소스를 현재 사용하고 있는 경우"
$criteria_bad = "시스템 DSN 부분의 데이터 소스를 현재 사용하고 있지 않은 경우"
$remediation = "사용하지 않는 불필요한 ODBC 데이터 소스 제거"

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
