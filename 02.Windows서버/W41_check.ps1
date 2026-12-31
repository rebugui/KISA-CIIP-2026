# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-41
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : NTP 및 시각 동기화 설정
# @Description : NTP 및 시각 동기화 설정으로 시스템간 시간 동기화 및 감사 정확성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-41"
$ITEM_NAME = "NTP 및 시각 동기화 설정"
$SEVERITY = "중"
$CATEGORY = "4.로그관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# Inspect the effective client settings, including Group Policy overrides.
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '유효한 시간 동기화 클라이언트 설정을 확인하십시오.'
$commandExecuted = '실행 없음: Windows 시간 서비스 조회 전 중단'
try {
    $config = @(Invoke-CiipCommand { w32tm /query /configuration 2>&1 } -Native)
    if ($LASTEXITCODE -ne 0) { throw 'Windows 시간 서비스 설정을 조회할 수 없습니다.' }
    $configurationText = $config -join [Environment]::NewLine
    $client = [regex]::Match($configurationText, '(?ims)^NtpClient[^\r\n]*\r?\n(?<settings>.*?)(?=\r?\n\s*\r?\n|\z)')
    $settings = $client.Groups['settings'].Value
    $mode = [regex]::Match($settings, '(?im)^Type:[ \t]*(\w+)').Groups[1].Value
    $enabled = [regex]::Match($settings, '(?im)^Enabled:[ \t]*([01])\b').Groups[1].Value
    $peer = [regex]::Match($settings, '(?im)^NtpServer:[ \t]*([^\s(]+)').Groups[1].Value

    if ($mode -eq 'NoSync') {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'Windows 시간 서비스의 동기화 유형이 NoSync입니다.'
    } elseif ($enabled -eq '1' -and $mode -eq 'NTP' -and $peer) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '시간 동기화 클라이언트에 NTP 피어가 설정되어 있습니다.'
    } elseif ($enabled -eq '1' -and $mode -in 'NT5DS','AllSync') {
        $summary = '도메인 또는 대체 공급자에 적용된 시간 원본을 확인하십시오.'
    }
    $commandOutput = @(
        "- NtpClient 동기화 유형: $(if ($mode) { $mode } else { '확인 불가' })"
        "- NtpClient 사용 여부: $(if ($enabled -eq '1') { '사용' } elseif ($enabled -eq '0') { '사용 안 함' } else { '확인 불가' })"
        "- NtpServer: $(if ($peer) { $peer } else { '확인 불가' })"
    ) -join "`n"
} catch {
    $commandOutput = '- Windows 시간 서비스 설정: 확인 불가'
}

# Define guideline variables
$purpose = "안전하고 승인된 Windows 시간 서비스 또는 자체 구축한 NTP 서버와 동기화하여 인증 및 감사하기 위함"
$threat = "시스템 간 시각 동기화 미흡으로 보안 사고 및 장애 발생 시 초기 대응이 불가한 위험이 존재함"
$criteria_good = "NTP 및 시각 동기화를 설정한 경우"
$criteria_bad = "NTP 및 시각 동기화를 설정하지 않은 경우"
$remediation = "NTP 및 시각 동기화 설정"

# Save results using lib
try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $ciipClock = @(Invoke-CiipCommand {
        $sourceLines = @(w32tm /query /source 2>&1)
        if ($sourceLines.Count) { Format-CiipNoteText ($sourceLines -join ' ') }
    } -Native -Display 'w32tm /query /source 2>&1 (민감 정보 생략)')
    if ($LASTEXITCODE -ne 0 -or !$ciipClock.Count) { throw '원본 확인 불가' }
    $commandOutput += "`n- 참고 현재 시간 원본: $($ciipClock -join ' ')"
} catch { $commandOutput += "`n- 참고 현재 시간 원본: 확인 불가" }
if (!$mode -or !$enabled -or ($mode -eq 'NTP' -and !$peer) -or $settings -match '\((Policy|정책)\)') {
    try {
        . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
        $commandOutput += Get-CiipRegistryNote 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' @('Type','NtpServer') 'W32Time Parameters 로컬 저장값'
    } catch { $commandOutput += "`n- 참고 W32Time Parameters: 확인 불가" }
}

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
