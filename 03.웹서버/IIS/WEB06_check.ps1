# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-06
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 상위 디렉터리 접근 제한 설정
# @Description : 상위 디렉터리 접근(Path Traversal, ../)을 차단하여 웹 문서 루트 외부의 중요 파일 및 디렉터리에 대한 무단 접근을 방지합니다. IIS는 기본적으로 상위 디렉터리 접근을 차단하지만 URL Rewrite 등의 설정에 따라 우회될 수 있으므로 확인이 필요합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-06"
$ITEM_NAME = "웹 서비스 상위 디렉터리 접근 제한 설정"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사이트와 응용 프로그램의 Classic ASP 상위 경로 설정을 확인하고, 하위 경로별 재정의 및 다른 처리기의 접근 제한을 담당자와 대조하세요.'
$commandExecuted = ''
$evidence = [System.Collections.Generic.List[string]]::new()
try {
    try {
        $imported = Import-Module WebAdministration -ErrorAction Stop
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $imported
    } catch {
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $null -Errors $_
        throw
    }
    $aspState = '확인 불가'
    try {
        $role = Invoke-CiipCommand { Get-WindowsFeature -Name Web-ASP -ErrorAction Stop } -Fields Name,InstallState
        if ($role.Name -eq 'Web-ASP' -and $role.InstallState) { $aspState = [string]$role.InstallState }
    } catch { }
    $evidence.Add("- Classic ASP 설치 상태: $aspState")
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,State,applicationPool)
    if (!$sites.Count) { $evidence.Add('- 조회된 IIS 사이트: 없음') }
    foreach ($site in $sites) {
        $locations = @([string]$site.Name)
        $pools = @{}
        $pools[[string]$site.Name] = $site.applicationPool
        $evidence.Add("- [$($site.Name)] 사이트 상태: $(if ($site.State) { $site.State } else { '확인 불가' })")
        try {
            foreach ($app in @(Invoke-CiipCommand { Get-WebApplication -Site $site.Name -ErrorAction Stop } `
                -Display "Get-WebApplication -Site $(ConvertTo-CiipArgument $site.Name) -ErrorAction Stop" -Fields Path,applicationPool)) {
                $location = "$($site.Name)$($app.Path)"
                $locations += $location
                $pools[$location] = $app.applicationPool
            }
        } catch { $evidence.Add("- $($site.Name) 응용 프로그램 목록: 조회 실패") }
        foreach ($location in $locations) {
            $value = '확인 불가'
            try {
                $property = Invoke-CiipCommand { Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $location -Filter 'system.webServer/asp' -Name enableParentPaths -ErrorAction Stop } `
                    -Display "Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(ConvertTo-CiipArgument $location) -Filter 'system.webServer/asp' -Name enableParentPaths -ErrorAction Stop" -Fields Value
                if ($property.Value -is [bool]) { $value = [string]$property.Value }
            } catch { }
            $parentText = if ($value -eq 'True') { '허용' } elseif ($value -eq 'False') { '차단' } else { '확인 불가' }
            $evidence.Add("- $location ASP 상위 경로: $parentText")
            if ($value -ne 'True' -or $aspState -ne 'Installed' -or $site.State -ne 'Started') { continue }
            $pool = [string]$pools[$location]
            if (!$pool) { $evidence.Add("- [$location] 응용 프로그램 풀: 확인 불가"); continue }
            $poolState = '확인 불가'
            try {
                $state = Invoke-CiipCommand { Get-WebAppPoolState -Name $pool -ErrorAction Stop } `
                    -Display "Get-WebAppPoolState -Name $(ConvertTo-CiipArgument $pool) -ErrorAction Stop" -Fields Value
                if ($state.Value) { $poolState = [string]$state.Value }
            } catch { }
            $evidence.Add("- [$location] 응용 프로그램 풀 [$pool] 상태: $poolState")
            if ($poolState -eq 'Started') {
                $finalResult = 'VULNERABLE'
                $status = '취약'
                $summary = '실행 중인 IIS 사이트와 응용 프로그램 풀에서 Classic ASP 상위 경로 접근을 허용합니다.'
            }
        }
    }
} catch { $evidence.Add('- IIS 사이트 목록 또는 관리 모듈: 조회 실패') }
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '상위 디렉터리 접근 제한 설정을 통해 비인가자의 특정 디렉터리에 대한 접근 및 열람을 제한하여 중요 파일 및 데이터를 보호하고,Unicode 버그 및 서비스 거부 공격 등을 방지하기 위함'
$threat = '상위 디렉터리로 이동하는 것이 가능할 경우 접근하고자하는 디렉터리의 하위 경로에서 상위로 이동하며 정보 탐색이 가능하여 중요 정보가 노출될 위험이 존재함 악의적인 목적을 가진 사용자가 중요 파일 및 디렉터리의 접근이 가능하여 데이터가 유출될 위험이 존재함'
$criteria_good = '상위 디렉터리 접근 기능을 제거한 경우'
$criteria_bad = '상위 디렉터리 접근 기능을 제거하지 않은 경우'
$remediation = '상위 디렉터리 접근 기능 제거 설정'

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
