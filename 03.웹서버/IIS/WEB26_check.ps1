param([string]$SiteName = $env:CIIP_IIS_LOG_SITE)

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-26
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 로그 디렉터리 및 파일 권한 설정
# @Description : IIS 로그 디렉터리(C:\Windows\System32\LogFiles) 및 파일의 권한을 제한하여 비인가자의 로그 파일 접근을 차단합니다. 로그 파일에는 공격자에게 유용한 정보가 포함될 수 있으며 권한 미설정 시 정보유출, 로그파일 훼손 및 변조 위험이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-26"
$ITEM_NAME = "로그 디렉터리 및 파일 권한 설정"
$SEVERITY = "중"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

. (Join-Path $PSScriptRoot 'lib/iis-log.ps1')
$script:CiipReportTarget = if ($SiteName) { 'iis:site:' + $SiteName.ToLowerInvariant() } else { 'iis:server' }
$scope = Get-IisConfiguredLogScope $SiteName
$state = Measure-IisLogPermissions $scope
$finalResult = $state.Verdict
$status = @{GOOD='양호'; VULNERABLE='취약'; MANUAL='수동진단'}[$finalResult]
$summary = switch ($finalResult) {
    'GOOD' { '확인한 IIS 파일 로그 범위는 일반 사용자의 접근이 제한되어 있습니다.' }
    'VULNERABLE' { 'IIS 로그 디렉터리 또는 파일에 일반 사용자 접근 허용을 확인했습니다.' }
    default { 'IIS 로그 저장 위치, 모든 디렉터리와 파일의 ACL, 위임된 계정과 그룹의 권한을 확인하세요.' }
}
$scopeLabel = if ($SiteName) { $SiteName } else { '전체 서버' }
$commandOutput = @(
    "- 범위: $scopeLabel"
    if ($scope.QueryFailed) { '- IIS 로그 구성: 확인 불가 (조회 실패)' }
    foreach ($site in $scope.UnknownSites) { "- [$site] 로그 설정: 확인 불가" }
    foreach ($parent in $scope.Parents) { "- 로그 상위 경로: $parent" }
    foreach ($root in $scope.Roots) { "- 로그 저장 위치: $root" }
    foreach ($field in 'Roots','Directories','Files','Exposed') {
        $label = @{Roots='저장 경로'; Directories='디렉터리'; Files='파일'; Exposed='일반 사용자 허용'}[$field]
        if ($scope.QueryFailed -and !$state.$field) { "- ${label}: 확인 불가" }
        else { "- ${label}: $($state.$field)개" }
    }
    foreach ($path in $state.ExposedPaths) { "- 일반 사용자 허용 경로: $path" }
    foreach ($path in $state.UnknownPaths) { "- 경로 확인 필요: $path" }
    "- 확인 필요: $($state.Unknown)건"
) -join "`n"

# lib를 통한 결과 저장
$purpose = '로그 파일에 공격자에게 유용한 정보가 들어 있을 수 있으므로 권한 관리를 통해 비인가자에 의한 정보 유출, 로그 파일의 훼손 및 변조를 방지하기 위함'
$threat = '로그 디렉터리 및 파일에 적절한 권한이 설정되어 있지 않은 경우, 비인가자가 로그 파일에 접근할 수 있으므로 사용자 및 시스템 정보 유출, 로그 파일 조작 등의 공격 위험이 존재함'
$criteria_good = '로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 없는 경우'
$criteria_bad = '로그 디렉터리 및 파일에 일반 사용자의 접근 권한이 있는 경우'
$remediation = '로그 디렉터리 및 파일에 일반 사용자 접근 권한 제거 설정'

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
    -CommandExecuted '실행 없음: 로그 저장 위치 조회 전 중단' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
