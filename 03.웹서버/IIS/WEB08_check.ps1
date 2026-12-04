# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-08
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 하
# @Title       : 웹 서비스 파일 업로드 및 다운로드 용량 제한
# @Description : IIS 전송 용량 설정과 적용 경로의 전송 제한 증적을 확인합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\..\lib"
. "${LIB_DIR}\result_manager.ps1"

$ITEM_ID = "WEB-08"
$ITEM_NAME = "웹 서비스 파일 업로드 및 다운로드 용량 제한"
$SEVERITY = "하"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

# Set each state after verifying all applicable transfer endpoints.
# LIMITED, DISABLED, UNLIMITED; missing or incomplete evidence is UNKNOWN.
$upload = $env:CIIP_IIS_UPLOAD_STATE
$download = $env:CIIP_IIS_DOWNLOAD_STATE
$states = @('LIMITED', 'DISABLED', 'UNLIMITED')
if ($upload -notin $states) { $upload = 'UNKNOWN' }
if ($download -notin $states) { $download = 'UNKNOWN' }
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사이트 설정과 실제 업로드·다운로드 경로의 제한을 확인하세요.'
$commandExecuted = 'Microsoft.Web.Administration.ServerManager.GetWebConfiguration'
$evidence = @("Upload=$upload Download=$download")
$manager = $null
$complete = $false
try {
    Add-Type -Path "$env:SystemRoot\System32\inetsrv\Microsoft.Web.Administration.dll" -ErrorAction Stop
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    $count = 0
    foreach ($site in $manager.Sites) {
        foreach ($app in $site.Applications) {
            $config = $manager.GetWebConfiguration($site.Name, $app.Path)
            $request = $config.GetSection('system.webServer/security/requestFiltering').GetChildElement('requestLimits')
            $asp = $config.GetSection('system.webServer/asp').GetChildElement('limits')
            $evidence += "$($site.Name)$($app.Path) maxAllowedContentLength=$($request.GetAttributeValue('maxAllowedContentLength')) maxRequestEntityAllowed=$($asp.GetAttributeValue('maxRequestEntityAllowed')) bufferingLimit=$($asp.GetAttributeValue('bufferingLimit'))"
            $count++
        }
    }
    $complete = $count -gt 0
} catch {
    $evidence += "설정 조회 실패: $_"
} finally {
    if ($manager) { $manager.Dispose() }
}
if ($upload -eq 'UNLIMITED' -or $download -eq 'UNLIMITED') {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '용량 제한이 없는 전송 경로가 확인됐습니다.'
} elseif ($complete -and $upload -ne 'UNKNOWN' -and $download -ne 'UNKNOWN') {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '확인한 업로드·다운로드 경로의 전송이 제한되거나 비활성화되어 있습니다.'
}
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '기반 시설 시스템은 원칙적으로 파일 업로드 및 다운로드를 금지하지만 불가피하게 파일의 업로드 및 다운로드 기능이 필요한 경우, 파일의 용량 제한을 설정하여 불필요한 업로드 및 다운로드를 방지해 서버의 과부하를 예방하고, 웹 서버 자원을 효율적으로 관리하기 위함'
$threat = '웹 서비스의 파일 업로드 및 다운로드의 용량을 제한하지 않은 경우, 악의적인 목적을 가진 사용자가 반복 업로드 및 웹 쉘 공격 등으로 시스템 권한을 탈취하거나 대용량 파일의 업로드 및 다운로드로 서버 자원을 고갈시켜 서비스 장애를 발생시킬 위험이 존재함'
$criteria_good = '파일 업로드 및 다운로드 용량을 제한한 경우'
$criteria_bad = '파일 업로드 및 다운로드 용량을 제한하지 않은 경우'
$remediation = '파일 업로드 및 다운로드 용량을 허용 가능한 최소 범위로 제한하여 설정'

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

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
