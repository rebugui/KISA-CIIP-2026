# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-35
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거
# @Description : 불필요한 ODBC/OLE-DB 데이터 소스 제거로 비인가 데이터베이스 접속 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-35"
$ITEM_NAME = "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브 제거"
$SEVERITY = "중"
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
Write-Host ""

$commandExecuted = '실행 없음: ODBC 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '시스템 DSN의 실제 사용 여부를 확인하십시오.'
try {
    $platforms = @('32-bit')
    if ([Environment]::Is64BitOperatingSystem) { $platforms += '64-bit' }
    $count = 0
    $unread = $false
    $details = foreach ($platform in $platforms) {
        $platformArg = ConvertTo-CiipArgument $platform
        # A failed query keeps what the others read. It never counts as an empty list.
        try {
            $sources = @(Invoke-CiipCommand { Get-OdbcDsn -DsnType System -Platform $platform -ErrorAction Stop } `
                -Display "Get-OdbcDsn -DsnType System -Platform $platformArg -ErrorAction Stop" -Fields Name,Platform,DriverName,DsnType)
            $count += $sources.Count
            "- $platform 시스템 DSN: $($sources.Count)개"
            if ($sources.Count) { "- $platform DSN 이름: $(if ($sources.Name) { $sources.Name -join ', ' } else { '확인 불가' })" }
        } catch {
            $unread = $true
            "- $platform 시스템 DSN: 확인 불가"
        }
        try {
            $drivers = @(Invoke-CiipCommand { Get-OdbcDriver -Platform $platform -ErrorAction Stop } `
                -Display "Get-OdbcDriver -Platform $platformArg -ErrorAction Stop" -Fields Name,Platform)
            "- $platform 등록 드라이버: $($drivers.Count)개"
            foreach ($driver in $drivers) {
                "- $platform 드라이버 이름: $(if ($driver.Name) { Format-CiipValue $driver.Name } else { '확인 불가' })"
            }
        } catch {
            $unread = $true
            "- $platform 등록 드라이버: 확인 불가"
        }
    }
    $commandOutput = $details -join [Environment]::NewLine
    if ($count -eq 0 -and !$unread) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '등록된 시스템 DSN이 없습니다.'
    }

} catch {
    $commandOutput = '- ODBC 시스템 목록: 확인 불가'
}

if ($env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW -in 'ALL_IN_USE','UNUSED_FOUND') {
    $commandOutput += "`n- 시스템 DSN 사용 여부(담당자 진술): $(if ($env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW -eq 'ALL_IN_USE') { '모두 사용' } else { '미사용 항목 있음' }) ($env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW)"
} elseif ($env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW) {
    $commandOutput += "`n- 시스템 DSN 사용 여부(담당자 진술): $env:CIIP_WINDOWS_SYSTEM_DSN_REVIEW (형식 오류)"
}

# Define guideline variables
$purpose = "불필요한 데이터 소스 및 드라이버를 ODBC 데이터 소스 관리자 도구를 이용해 제거하여 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함"
$threat = "불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자에 의한 데이터베이스 접속 및 자료 유출이 존재함"
$criteria_good = "시스템 DSN 부분의 데이터 소스를 현재 사용하고 있는 경우"
$criteria_bad = "시스템 DSN 부분의 데이터 소스를 현재 사용하고 있지 않은 경우"
$remediation = "사용하지 않는 불필요한 ODBC 데이터 소스 제거"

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
