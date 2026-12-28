
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-04
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 디렉터리 리 스팅 방지 설정
# @Description : 웹 서버의 디렉터리 리스팅(Directory Listing) 기능을 비활성화하여 중요 파일 및 디렉터리 구조 정보 노출을 방지합니다. 디렉터리 리스팅이 활성화되면 공격자가 웹 서버의 파일 구조를 쉽게 파악할 수 있어 보안 위협이 증가합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-04"
$ITEM_NAME = "웹 서비스 디렉터리 리 스팅 방지 설정"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = '실행 없음: IIS 조회 전 중단'
$enabled = $false
$unverified = $false
$checked = 0
$evidence = New-Object 'System.Collections.Generic.List[string]'
$manager = $null
try {
    Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    $commandExecuted = '(New-Object Microsoft.Web.Administration.ServerManager).Sites'
    foreach ($site in $manager.Sites) {
        $roots = @{}
        foreach ($app in $site.Applications) {
            foreach ($directory in $app.VirtualDirectories) {
                $url = $app.Path.TrimEnd('/') + $directory.Path
                $roots[$url.TrimEnd('/') + '/'] = [Environment]::ExpandEnvironmentVariables($directory.PhysicalPath)
            }
        }
        $pending = New-Object System.Collections.Stack
        foreach ($url in $roots.Keys) {
            $pending.Push(@{ Url = $url; Physical = $roots[$url] })
        }
        while ($pending.Count) {
            $entry = $pending.Pop()
            $url = $entry.Url.TrimEnd('/')
            if (-not $url) { $url = '/' }
            $scope = "$($site.Name)$url"
            try {
                if ($roots.ContainsKey($entry.Url)) { $commandExecuted += "; GetWebConfiguration('$($site.Name)', '$url' 및 하위) system.webServer/directoryBrowse@enabled" }
                $config = $manager.GetWebConfiguration($site.Name, $url)
                $value = $config.GetSection('system.webServer/directoryBrowse').GetAttributeValue('enabled')
                if ($value -isnot [bool]) { throw 'enabled 속성 확인 필요' }
                $checked++
                if ($value) {
                    $enabled = $true
                    $evidence.Add("$scope directoryBrowse.enabled=True")
                }
                if ($entry.Physical -notmatch '^[a-zA-Z]:\\') { throw '로컬 실제 경로 확인 필요' }
                if ($roots.ContainsKey($entry.Url)) { $commandExecuted += "; Get-Item, Get-ChildItem -Directory -LiteralPath '$($entry.Physical)' (하위 디렉터리 포함)" }
                $physical = Get-Item -LiteralPath $entry.Physical -Force -ErrorAction Stop
                if (-not $physical.PSIsContainer -or ($physical.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw '디렉터리 또는 재분석 지점 확인 필요'
                }
                foreach ($child in (Get-ChildItem -LiteralPath $physical.FullName -Directory -Force -ErrorAction Stop)) {
                    $childUrl = $entry.Url + $child.Name + '/'
                    if (-not $roots.ContainsKey($childUrl)) {
                        $pending.Push(@{ Url = $childUrl; Physical = $child.FullName })
                    }
                }
            } catch {
                $unverified = $true
                $evidence.Add("$scope 확인 필요: $_")
            }
        }
    }
} catch {
    $unverified = $true
    $evidence.Add("IIS 구성 조회 실패: $_")
} finally {
    if ($null -ne $manager) { $manager.Dispose() }
}
if ($enabled) {
    $finalResult = 'VULNERABLE'
    $summary = '디렉터리 검색을 허용하는 IIS 경로가 있습니다.'
    $status = '취약'
} elseif ($checked -gt 0 -and -not $unverified) {
    $finalResult = 'GOOD'
    $summary = '확인한 IIS 가상 경로와 실제 하위 디렉터리 모두 디렉터리 검색이 비활성입니다.'
    $status = '양호'
} else {
    $finalResult = 'MANUAL'
    $summary = '응용 프로그램 및 가상 디렉터리 조회 결과와 하위 콘텐츠 경로의 개별 설정을 확인하십시오.'
    $status = '수동진단'
}
$evidence.Insert(0, "유효 설정 확인 경로: $checked")
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '웹 서버에 대한 디렉터리 리스 팅 기능을 차단하여 디렉터리 내의 모든 파일에 대한 접근 및 정보 노출을 차단하기 위함'
$threat = '디렉터리 리스 팅 기능이 차단되지 않은 경우, 비인가자가 해당 디렉터리 내의 모든 파일의 리스트 확인 및 접근이 가능하고, 웹 서버의 구조 및 백업 파일이나 소스 파일 등 공개되면 안 되는 중요 파일들이 노출될 위험이 존재함'
$criteria_good = '디렉터리 리스팅이 설정되지 않은 경우'
$criteria_bad = '디렉터리 리스팅이 설정된 경우'
$remediation = '디렉터리 리스팅 기능 차단 설정'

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
