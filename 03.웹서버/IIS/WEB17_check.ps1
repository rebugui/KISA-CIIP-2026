# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-17
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 가상 디렉터리 삭제
# @Description : 불필요한 가상 디렉터리(Virtual Directories)를 삭제하여 디렉터리 트래버설 공격 및 정보 노출을 방지합니다. 불필요한 가상 디렉터리 존재 시 공격자가 예상치 못한 경로로 접근하여 정보 유출이 가능합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-17"
$ITEM_NAME = "웹 서비스 가상 디렉터리 삭제"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = '사이트와 앱의 가상 디렉터리 목록을 확인하고 추가 경로의 업무상 필요성을 대조하세요.'
$commandExecuted = ''
$facts = [Collections.Generic.List[string]]::new()
$complete = $true
$extra = 0
$manager = $null
try {
    $dll = Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll'
    Invoke-CiipCommand { Add-Type -Path $dll -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
    try { $manager = New-Object Microsoft.Web.Administration.ServerManager }
    catch { Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_; throw }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    $sites = Read-CiipIisSites $manager
    if (!$sites.Count) { $complete = $false; $facts.Add('- IIS 사이트: 없음') }
    foreach ($site in $sites) {
        $name = [string]$site.Name
        if (!$name) { $complete = $false; $facts.Add('- 사이트 이름: 확인 불가'); continue }
        $apps = @(Invoke-CiipCommand { $site.Applications } -Fields Path)
        if (!$apps.Count -or '/' -notin $apps.Path) {
            $complete = $false
            $facts.Add("- [$name] 기본 앱: 확인 불가")
        }
        foreach ($app in $apps) {
            $scope = "$name$($app.Path)"
            if (!$app.Path) { $complete = $false; $facts.Add("- [$name] 앱 경로: 확인 불가"); continue }
            $dirs = @(Invoke-CiipCommand { $app.VirtualDirectories } -Fields Path,PhysicalPath)
            if (!$dirs.Count -or '/' -notin $dirs.Path) {
                $complete = $false
                $facts.Add("- [$scope] 기본 가상 디렉터리: 확인 불가")
            }
            foreach ($dir in $dirs) {
                if (!$dir.Path -or !$dir.PhysicalPath) { $complete = $false }
                if ($dir.Path -and $dir.Path -ne '/') { $extra++ }
                $virtual = if ($dir.Path) { $dir.Path } else { '확인 불가' }
                $physical = if ($dir.PhysicalPath) { $dir.PhysicalPath } else { '확인 불가' }
                $facts.Add("- [$scope] 가상 디렉터리 [$virtual] 물리 경로: $physical")
            }
        }
    }
} catch {
    $complete = $false
    $facts.Add("- IIS 가상 디렉터리 목록: 확인 불가 ($($_.Exception.GetType().Name))")
} finally {
    if ($manager) { $manager.Dispose() }
}
if ($complete -and !$extra) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '모든 사이트와 앱에 기본 루트 외의 가상 디렉터리가 없습니다.'
} elseif (!$complete) {
    $summary = '가상 디렉터리 목록의 일부 또는 전체를 자동 수집하지 못했습니다. 사이트와 앱의 목록을 확인하고 추가 경로의 업무상 필요성을 대조하세요.'
}
$facts.Add("- 추가 가상 디렉터리: $(if ($complete) { "${extra}개" } else { '확인 불가 (목록 불완전)' })")
$commandOutput = $facts -join "`n"

$purpose = '불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함'
$threat = '불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함'
$criteria_good = '불필요한 가상 디렉터리가 존재하지 않는 경우'
$criteria_bad = '불필요한 가상 디렉터리가 존재하는 경우'
$remediation = '불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정'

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
