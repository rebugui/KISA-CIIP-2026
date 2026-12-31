# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-62
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 시작 프로그램 목록 분석
# @Description : 시작 프로그램 목록 분석으로 악성 프로그램 실행 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-62"
$ITEM_NAME = "시작 프로그램 목록 분석"
$SEVERITY = "중"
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

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '시작 목록의 정기 점검 기록과 부팅 시 불필요한 프로그램·서비스 실행 여부를 확인하십시오.'
$commandExecuted = '실행 없음: 시작 프로그램 조회 전 중단'
try {
    $entries = @(Invoke-CiipCommand { Get-CimInstance Win32_StartupCommand -ErrorAction Stop } -Fields Name,Location)
    $details = @("- 시작 프로그램 수: $($entries.Count)")
    $details += $entries | ForEach-Object { "- 시작 프로그램: $($_.Name) (위치: $($_.Location))" }
    $commandOutput = $details -join [Environment]::NewLine

} catch {
    $commandOutput = '- 시작 프로그램 목록: 확인 불가 (조회 실패)'
}
$periodic = $env:CIIP_WINDOWS_STARTUP_PERIODIC_REVIEW
$unnecessary = $env:CIIP_WINDOWS_UNNECESSARY_STARTUP
if ($periodic) { $commandOutput += "`n- 정기 점검 여부(담당자 진술): $periodic" }
if ($unnecessary) { $commandOutput += "`n- 불필요 항목 실행 여부(담당자 진술): $unnecessary" }

# 2. lib를 통한 결과 저장
$purpose = "불필요한 시작 프로그램을 삭제하거나 비활성화하여 악의적인 공격을 차단하기 위함"
$threat = "Windows 시작 시 너무 많은 시작 프로그램이 동시에 실행되면 속도가 저하되는 문제가 발생하며, 공격자가 심어 놓은 악성 프로그램이나 해킹 도구가 실행되어 시스템에 피해를 줄 위험이 존재함"
$criteria_good = "시작 프로그램 목록을 정기적으로 검사하고 불필요한 서비스를 비활성화한 경우"
$criteria_bad = "시작 프로그램 목록을 정기적으로 검사하지 않고, 부팅 시 불필요한 서비스도 실행되고 있는 경우"
$remediation = "시작 프로그램 목록의 정기적인 검사 실시 및 불필요한 서비스 비활성화 설정"

try {
    foreach ($ciipStartup in $entries) {
        if ($ciipStartup.Location -notmatch '^(?:HK(?:CU|LM)\\(?:SOFTWARE\\)?(?:Wow6432Node\\)?Microsoft\\Windows\\CurrentVersion\\)?Run$') { continue }
        $ciipProgram = '확인 불가'
        if ([string]$ciipStartup.Command -match '^\s*(?:"([^"@?\r\n]+\.exe)"|([^\s"@?]+\.exe))(?=\s|$)(.*)$') {
            $ciipTarget = $Matches[1] + $Matches[2]
            $ciipArgs = $Matches[3].Trim()
            if ($ciipTarget -match '^(?:[A-Za-z]:\\|%[A-Za-z0-9_]+%\\|[\w.-]+\.exe$)' -and $ciipTarget -notmatch '://|[=;]') {
                $ciipProgram = $ciipTarget
                if ($ciipArgs) {
                    if ($ciipArgs -match '^(?:(?:/|--?)(?:silent|minimized|background|autostart|tray|startup|quiet)(?:\s+|$))+$') {
                        $ciipProgram += " $ciipArgs"
                    } else { $ciipProgram += ' (인수 생략)' }
                }
            }
        }
        $commandOutput += "`n- 참고 Run [$($ciipStartup.Name)]: $ciipProgram"
    }
} catch { $commandOutput += "`n- 참고 Run 실행 경로: 확인 불가" }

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
