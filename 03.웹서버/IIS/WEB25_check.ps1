# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-25
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : X-XSS-Protection HTTP 헤더를 설정하여 XSS(Cross-Site Scripting) 공격을 방지합니다. X-XSS-Protection 헤더 미설정 시 브라우저의 XSS 필터가 비활성화되어 XSS 공격에 취약합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-25"
$ITEM_NAME = "주기적 보안 패치 및 벤더 권고 사항 적용"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS 버전과 Windows 빌드를 공급사 보안 업데이트 및 기관의 정기 패치 적용 기록과 대조하세요."
$iis = $null
$os = $null
try {
    $iis = Invoke-CiipCommand { Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction Stop } -Fields MajorVersion,MinorVersion
    $os = Invoke-CiipCommand { Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop } -Fields CurrentBuildNumber,UBR
    if ($null -eq $iis.MajorVersion -or $null -eq $iis.MinorVersion -or
        -not $os.CurrentBuildNumber -or $null -eq $os.UBR) {
        throw '버전 또는 빌드 정보가 불완전합니다.'
    }
    $commandOutput = "- IIS 버전: $($iis.MajorVersion).$($iis.MinorVersion)`n- Windows 빌드: $($os.CurrentBuildNumber).$($os.UBR)"
} catch {
    $version = if ($null -ne $iis.MajorVersion -and $null -ne $iis.MinorVersion) { "$($iis.MajorVersion).$($iis.MinorVersion)" } else { '확인 불가' }
    $build = if ($os.CurrentBuildNumber -and $null -ne $os.UBR) { "$($os.CurrentBuildNumber).$($os.UBR)" } else { '확인 불가' }
    $commandOutput = "- IIS 버전: $version`n- Windows 빌드: $build"
}

# 2. lib를 통한 결과 저장
$purpose = '주기적인 최신 보안 패치를 통해 보안성 및 시스템 안정성을 확보하기 위함'
$threat = '주기적으로 최신 보안 패치를 적용하지 않을 경우, 알려진 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고 발생 위험이 존재함'
$criteria_good = '최신 보안 패치가 적용되어 있으며, 패치 적용 정책을 수립하여 주기적인 패치 관리를 하는 경우'
$criteria_bad = '최신 보안 패치가 적용되어 있지 않거나 패치 적용 정책을 수립 및 주기적인 패치 관리를 하지 않는 경우'
$remediation = '패치 적용에 따른 서비스 영향 정도를 정확히 파악하여 주기적인 패치 적용 정책 수립 및 적용하도록 설정'

try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $null $null
} catch { $commandOutput += "`n- 참고 IIS 정보: 확인 불가" }
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted '' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
