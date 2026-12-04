# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-13
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹서비스설정파일노출제한
# @Description : IIS 응용 프로그램의 DB 연결 파일 요청 필터와 처리기 매핑을 점검합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\..\lib"
. "${LIB_DIR}\result_manager.ps1"

$ITEM_ID = "WEB-13"
$ITEM_NAME = "웹서비스설정파일노출제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = "ServerManager.GetWebConfiguration: requestFiltering/fileExtensions, handlers"
$evidence = @()
$violation = $false
$manager = $null
try {
    Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    foreach ($site in $manager.Sites) {
        foreach ($app in $site.Applications) {
            $scope = "$($site.Name)$($app.Path)"
            try {
                $config = $manager.GetWebConfiguration($site.Name, $app.Path)
                $filters = $config.GetSection('system.webServer/security/requestFiltering').GetChildElement('fileExtensions')
                $entries = $filters.GetCollection()
                foreach ($ext in '.asa', '.asax') {
                    $allowed = $filters.GetAttributeValue('allowUnlisted')
                    foreach ($entry in $entries) {
                        if ($entry.GetAttributeValue('fileExtension') -eq $ext) {
                            $allowed = $entry.GetAttributeValue('allowed')
                            break
                        }
                    }
                    if ($allowed -isnot [bool]) { throw "확장자 허용 설정 확인 불가" }
                    $evidence += "$scope $ext allowed=$allowed"
                    if ($allowed) { $violation = $true }
                }
                foreach ($handler in $config.GetSection('system.webServer/handlers').GetCollection()) {
                    if ($handler.GetAttributeValue('path') -in '*.asa', '*.asax') {
                        $evidence += "$scope handler=$($handler.GetAttributeValue('name')) path=$($handler.GetAttributeValue('path')) type=$($handler.GetAttributeValue('type'))"
                    }
                }
            } catch {
                $evidence += "$scope 설정 확인 실패: $_"
            }
        }
    }
} catch {
    $evidence += "IIS 설정 확인 실패: $_"
} finally {
    if ($null -ne $manager) { $manager.Dispose() }
}

if ($violation) {
    $finalResult = "VULNERABLE"
    $status = "취약"
    $summary = "응용 프로그램의 유효 요청 필터에서 .asa 또는 .asax 확장자를 허용합니다."
} else {
    $finalResult = "MANUAL"
    $status = "수동진단"
    $summary = "하위 경로별 예외, 처리기 매핑의 필요성과 실제 DB 연결 파일에 대한 일반 사용자 접근권한을 확인하십시오."
}
$commandOutput = if ($evidence.Count) { $evidence -join "`n" } else { "점검할 IIS 응용 프로그램을 확인할 수 없습니다." }

# 가이드라인 변수
$purpose = '웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함'
$threat = '웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함'
$criteria_good = '일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우'
$criteria_bad = '일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우'
$remediation = 'DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정'

# 결과 저장
Save-DualResult -ItemId "${ITEM_ID}" `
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
