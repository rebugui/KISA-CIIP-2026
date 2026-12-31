# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-06
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 상위 디렉터리 접근 제한 설정
# @Description : 상위 디렉터리 접근(Path Traversal, ../)을 차단하여 웹 문서 루트 외부의 중요 파일 및 디렉터리에 대한 무단 접근을 방지합니다. 사이트와 응용 프로그램, 하위 경로별 Classic ASP의 부모 경로 사용(enableParentPaths) 설정으로 판정합니다.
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

$commandExecuted = ''
$evidence = [System.Collections.Generic.List[string]]::new()
$enabled = $false
$unverified = $false
$checked = 0
$siteCount = 0
$noSites = $false
$aspState = '확인 불가'
$manager = $null
try {
    $role = Invoke-CiipCommand { Get-WindowsFeature -Name Web-ASP -ErrorAction Stop } -Fields Name,InstallState
    if ($role.Name -eq 'Web-ASP' -and $role.InstallState) { $aspState = [string]$role.InstallState }
} catch { }
# Available과 Removed만 설치되지 않은 상태다. 설치·제거 대기 중이거나 읽지 못하면 설정값으로 판정한다.
$aspMissing = $aspState -in 'Available','Removed'
$evidence.Add("- Classic ASP 설치 상태: $aspState$(if ($aspMissing) { ' (설치되지 않음)' })")
try {
    $assembly = "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    Invoke-CiipCommand { Add-Type -Path $assembly } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly)"
    try {
        $manager = New-Object Microsoft.Web.Administration.ServerManager
    } catch {
        Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_
        throw
    }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    $sites = Read-CiipIisSites $manager
    $hostLocations = @()
    try {
        $hostLocations = @($manager.GetApplicationHostConfiguration().GetLocationPaths())
        Add-CiipCommandResult -Display '$manager.GetApplicationHostConfiguration().GetLocationPaths()' -Value $hostLocations
    } catch {
        Add-CiipCommandResult -Display '$manager.GetApplicationHostConfiguration().GetLocationPaths()' -Errors $_
        $unverified = $true
        $evidence.Add('- 서버 설정의 하위 경로별 설정 목록: 확인 불가')
    }
    foreach ($site in $sites) {
        $siteCount++
        $name = [string]$site.Name
        $state = ''
        try {
            $state = [string]$site.State
            Add-CiipCommandResult -Display '$site.State' -Value $state
        } catch { Add-CiipCommandResult -Display '$site.State' -Errors $_ }
        $evidence.Add("- [$name] 사이트 상태: $(if ($state) { $state } else { '확인 불가' })")
        $urls = [Collections.Generic.List[string]]::new()
        $applications = $site.Applications
        Add-CiipCommandResult -Display '$site.Applications' -Value $applications -Fields Path,ApplicationPoolName
        if (!$applications.Count) {
            $unverified = $true
            $evidence.Add("- [$name] 응용 프로그램 목록: 확인 불가 (항목 없음)")
        }
        foreach ($app in $applications) {
            $directories = $app.VirtualDirectories
            Add-CiipCommandResult -Display '$app.VirtualDirectories' -Value $directories -Fields Path,PhysicalPath
            $base = ([string]$app.Path).TrimEnd('/')
            $urls.Add("$base/")
            if (!$directories.Count) {
                $unverified = $true
                $evidence.Add("- [$name$base/] 가상 디렉터리 목록: 확인 불가 (항목 없음)")
            }
            foreach ($directory in $directories) {
                $url = $base + $directory.Path
                $urls.Add($url)
                # 하위 폴더의 web.config가 설정을 바꿀 수 있다.
                try {
                    $path = [Environment]::ExpandEnvironmentVariables([string]$directory.PhysicalPath).TrimEnd('\', '/')
                    if (![IO.Path]::IsPathRooted($path) -or $path -match '%[^%]+%') { throw '실제 경로 확인 필요' }
                    $slash = [IO.Path]::DirectorySeparatorChar
                    $files = [Collections.Generic.List[string]]::new()
                    # 링크는 따라가되, 지나온 폴더로 돌아가는 링크는 같은 내용이 되풀이되므로 따라가지 않는다.
                    $folders = 0
                    $walked = [Collections.Generic.List[string]]::new()
                    $pending = [Collections.Generic.Stack[object]]::new()
                    $walked.Add([IO.Path]::GetFullPath("$path$slash").TrimEnd($slash))
                    $pending.Push(@($path, $walked[0], @()))
                    while ($pending.Count) {
                        $folder, $real, $passed = $pending.Pop()
                        $folders++
                        $display = "[IO.Directory]::GetFiles($(ConvertTo-CiipArgument "$folder$slash"),'web.config')"
                        try {
                            foreach ($file in [IO.Directory]::GetFiles("$folder$slash", 'web.config')) { $files.Add($file) }
                            $display = "[IO.Directory]::GetDirectories($(ConvertTo-CiipArgument "$folder$slash"))"
                            foreach ($sub in [IO.Directory]::GetDirectories("$folder$slash")) {
                                $subReal = "$real$slash$([IO.Path]::GetFileName($sub))"
                                $subPassed = $passed
                                if ([IO.File]::GetAttributes($sub) -band [IO.FileAttributes]::ReparsePoint) {
                                    try {
                                        $target = (Invoke-CiipCommand { Get-Item -LiteralPath $sub -Force } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $sub) -Force" -Fields FullName,LinkType,Target).Target -join ''
                                        if ($target) { $subReal = [IO.Path]::GetFullPath([IO.Path]::Combine($real, $target)).TrimEnd($slash) }
                                    } catch {
                                        $unverified = $true
                                        $evidence.Add("- [$name$url] 링크 대상: 확인 불가 ($sub)")
                                        continue
                                    }
                                    $subPassed = @($passed) + $real
                                    if (@($subPassed | Where-Object { "$_$slash".StartsWith("$subReal$slash", [StringComparison]::OrdinalIgnoreCase) }).Count) {
                                        # 검색하는 폴더 안으로 돌아가는 링크이면 빠지는 설정이 없다.
                                        $known = @($walked | Where-Object { "$subReal$slash".StartsWith("$_$slash", [StringComparison]::OrdinalIgnoreCase) }).Count
                                        if (!$known) { $unverified = $true }
                                        $evidence.Add("- [$name$url] 상위 폴더로 돌아가는 링크: $sub (대상: $subReal, $(if ($known) { '이미 검색하는 폴더' } else { '따라가지 않음' }))")
                                        continue
                                    }
                                    $walked.Add($subReal)
                                }
                                $pending.Push(@($sub, $subReal, $subPassed))
                            }
                        } catch {
                            # 읽지 못한 폴더가 있어도 읽은 폴더의 설정은 판정에 쓴다.
                            Add-CiipCommandResult -Display $display -Errors $_
                            $unverified = $true
                            $evidence.Add("- [$name$url] 하위 폴더 web.config 목록: 확인 불가 (읽지 못한 폴더: $folder)")
                        }
                    }
                    Add-CiipCommandResult -Display "[IO.Directory]::GetFiles($(ConvertTo-CiipArgument "$path$slash"),'web.config')  # 하위 폴더까지 폴더 ${folders}개에서 실행" `
                        -Value $(if ($files.Count) { $files } else { '조회 0건' })
                    foreach ($file in $files) {
                        $child = [IO.Path]::GetDirectoryName($file).Substring($path.Length).Replace('\','/').Trim('/')
                        if ($child) { $urls.Add($url.TrimEnd('/') + '/' + $child) }
                    }
                } catch {
                    $unverified = $true
                    $evidence.Add("- [$name$url] 하위 폴더 web.config 목록: 확인 불가")
                }
            }
        }
        $configured = $urls.Count
        foreach ($location in $hostLocations) {
            if ($location -like "$([WildcardPattern]::Escape($name))/*") { $urls.Add($location.Substring($name.Length)) }
        }
        $seen = @{}
        # web.config 안의 location 경로는 읽는 도중 목록 끝에 더하고, 더한 경로에서는 다시 찾지 않는다.
        for ($i = 0; $i -lt $urls.Count; $i++) {
            $url = '/' + $urls[$i].Trim('/')
            if ($seen.ContainsKey($url)) { continue }
            $seen[$url] = $true
            $scope = if ($url -eq '/') { $name } else { "$name$url" }
            $query = "`$manager.GetWebConfiguration($(ConvertTo-CiipArgument $name), $(ConvertTo-CiipArgument $url))"
            $value = $null
            try {
                $config = $manager.GetWebConfiguration($name, $url)
                $value = $config.GetSection('system.webServer/asp').GetAttributeValue('enableParentPaths')
                Add-CiipCommandResult -Display "$query.GetSection('system.webServer/asp').GetAttributeValue('enableParentPaths')" -Value $value
            } catch {
                Add-CiipCommandResult -Display "$query.GetSection('system.webServer/asp').GetAttributeValue('enableParentPaths')" -Errors $_
            }
            if ($value -is [bool]) {
                $checked++
                if ($value) { $enabled = $true }
                $evidence.Add("- $scope ASP 상위 경로: $(if ($value) { '허용' } else { '차단' })")
            } else {
                $unverified = $true
                $evidence.Add("- $scope ASP 상위 경로: 확인 불가")
                continue
            }
            if ($i -ge $configured) { continue }
            try {
                $locations = @($config.GetLocationPaths())
                Add-CiipCommandResult -Display "$query.GetLocationPaths()" -Value $(if ($locations.Count) { $locations } else { '조회 0건' })
                foreach ($location in $locations) {
                    if ($location -and $location -ne '.') { $urls.Add($url.TrimEnd('/') + '/' + $location) }
                }
            } catch {
                Add-CiipCommandResult -Display "$query.GetLocationPaths()" -Errors $_
                $unverified = $true
                $evidence.Add("- $scope 하위 경로별 설정 목록: 확인 불가")
            }
        }
    }
    if (!$siteCount) { $noSites = $true; $evidence.Add('- 조회된 IIS 사이트: 없음') }
} catch {
    $unverified = $true
    $evidence.Add('- IIS 사이트 목록 또는 설정: 조회 실패')
} finally {
    if ($null -ne $manager) { $manager.Dispose() }
}
$evidence.Add('- PHP, ASP.NET 등 다른 기능의 상위 경로 접근: 확인하지 않음')
if ($aspMissing) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = 'Classic ASP가 설치되지 않아 상위 경로 사용 기능이 없습니다. PHP, ASP.NET 등 다른 기능의 상위 경로 접근은 확인하지 않았습니다.'
} elseif ($enabled) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = 'Classic ASP의 상위 경로 사용이 켜진 IIS 경로가 있습니다. 중지된 사이트도 설정값으로 판정합니다.'
} elseif ($checked -and !$unverified) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '확인한 모든 IIS 사이트와 응용 프로그램에서 Classic ASP의 상위 경로 사용이 꺼져 있습니다. PHP, ASP.NET 등 다른 기능의 상위 경로 접근은 확인하지 않았습니다.'
} elseif ($noSites) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = 'IIS에 등록된 사이트가 없어 사이트별 Classic ASP 상위 경로 설정을 확인하지 않았습니다. IIS 관리자에서 사이트가 없는 것이 맞는지 확인하세요.'
} else {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '일부 또는 전체 IIS 경로의 Classic ASP 상위 경로 설정을 읽지 못했습니다. IIS 관리자의 ASP > 부모 경로 사용 값을 사이트와 응용 프로그램별로 확인하세요.'
}
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '상위 디렉터리 접근 제한 설정을 통해 비인가자의 특정 디렉터리에 대한 접근 및 열람을 제한하여 중요 파일 및 데이터를 보호하고,Unicode 버그 및 서비스 거부 공격 등을 방지하기 위함'
$threat = '상위 디렉터리로 이동하는 것이 가능할 경우 접근하고자하는 디렉터리의 하위 경로에서 상위로 이동하며 정보 탐색이 가능하여 중요 정보가 노출될 위험이 존재함 악의적인 목적을 가진 사용자가 중요 파일 및 디렉터리의 접근이 가능하여 데이터가 유출될 위험이 존재함'
$criteria_good = '상위 디렉터리 접근 기능을 제거한 경우'
$criteria_bad = '상위 디렉터리 접근 기능을 제거하지 않은 경우'
$remediation = '상위 디렉터리 접근 기능 제거 설정'

try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $sites $null
} catch { $commandOutput += "`n- 참고 IIS 정보: 확인 불가" }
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
