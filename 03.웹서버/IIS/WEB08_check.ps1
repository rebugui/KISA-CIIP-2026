# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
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

# 플랫폼 공통 보고 모듈 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-08"
$ITEM_NAME = "웹 서비스 파일 업로드 및 다운로드 용량 제한"
$SEVERITY = "하"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

# 담당자가 확인한 전송 경로 상태를 기록한다. 상태값만으로 양호를 확정하지 않는다.
# LIMITED, DISABLED, UNLIMITED; 누락되거나 불완전한 증적은 UNKNOWN.
$upload = $env:CIIP_IIS_UPLOAD_STATE
$download = $env:CIIP_IIS_DOWNLOAD_STATE
$states = @('LIMITED', 'DISABLED', 'UNLIMITED')
if ($upload -notin $states) { $upload = 'UNKNOWN' }
if ($download -notin $states) { $download = 'UNKNOWN' }
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사이트 설정과 실제 업로드·다운로드 경로의 제한값 및 기관 허용 한도를 대조하세요.'
$commandExecuted = '실행 없음: IIS 조회 전 중단'
$evidence = @("Upload=$upload Download=$download")
$manager = $null
$complete = $false
try {
    Add-Type -Path "$env:SystemRoot\System32\inetsrv\Microsoft.Web.Administration.dll" -ErrorAction Stop
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    $count = 0
    $commandExecuted = '(New-Object Microsoft.Web.Administration.ServerManager).Sites'
    foreach ($site in $manager.Sites) {
        foreach ($app in $site.Applications) {
            $commandExecuted += "; GetWebConfiguration('$($site.Name)', '$($app.Path)') system.webServer/security/requestFiltering/requestLimits, system.webServer/asp/limits"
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
if ($upload -eq 'UNLIMITED') {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '담당자가 용량 제한이 없는 전송 경로를 확인했습니다.'
} elseif ($download -eq 'UNLIMITED') {
    $summary = '담당자 입력(다운로드 제한 없음)은 증적이 없으므로 해당 다운로드 경로와 실효 제한 설정을 확인하세요.'
} elseif ($complete -and $upload -ne 'UNKNOWN' -and $download -ne 'UNKNOWN') {
    $summary = '전송 상태와 IIS 요청 한도를 수집했습니다. 다운로드 경로별 실효 제한값과 기관 허용 한도를 대조해야 합니다.'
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
