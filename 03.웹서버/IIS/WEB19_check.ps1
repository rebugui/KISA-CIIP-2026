# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-19
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 SSI(Server Side Includes)사용 제한
# @Description : SSI(Server-Side Includes) 사용을 제한하여 악의적인 명령 실행 공격을 방지합니다. SSI 활성화 시 공격자가 악의적인 스크립트를 삽입하여 시스템 명령을 실행할 수 있는 보안 위협이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-19"
$ITEM_NAME = "웹 서비스 SSI(Server Side Includes)사용 제한"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Get-IisSsiMappingState($Handlers, $Modules, $SsiModules, $Scope, $Details) {
    if ($null -eq $Handlers -or $null -eq $Modules) { throw '처리기 또는 모듈 구성을 확인할 수 없습니다.' }
    $enabled = @{}
    try { $moduleList = $Modules.GetCollection() }
    catch { Add-CiipCommandResult -Display '$Modules.GetCollection()' -Errors $_; throw }
    Add-CiipCommandResult -Display '$Modules.GetCollection()' -Value (Format-CiipValue $moduleList)
    try { $handlerList = $Handlers.GetCollection() }
    catch { Add-CiipCommandResult -Display '$Handlers.GetCollection()' -Errors $_; throw }
    Add-CiipCommandResult -Display '$Handlers.GetCollection()' -Value (Format-CiipValue $handlerList)
    if ($null -eq $moduleList -or $null -eq $handlerList) { throw '구성 컬렉션 조회 실패' }
    foreach ($module in $moduleList) {
        $key = [string](Invoke-CiipCommand { $module.GetAttributeValue('name') })
        if (-not $key) { throw '모듈 이름 조회 실패' }
        $enabled[$key] = [string](Invoke-CiipCommand { $module.GetAttributeValue('preCondition') })
    }
    $access = [string](Invoke-CiipCommand { $Handlers.GetAttributeValue('accessPolicy') })
    $masks = @{None=0; Read=1; Write=2; Script=512; Execute=4; Source=16}
    # requireAccess is an enumeration. accessPolicy uses distinct bit flags.
    $requires = @{'0'=0; '1'=1; '2'=2; '3'=512; '4'=4; None=0; Read=1; Write=2; Script=512; Execute=4}
    $bits = 0
    if ($access -match '^\d+$') { $bits = [int]$access }
    else {
        foreach ($part in ($access -split ',')) {
            $key = $part.Trim()
            if ($masks.ContainsKey($key)) { $bits = $bits -bor $masks[$key] }
            else { $bits = -1; break }
        }
    }
    $uncertain = $false
    $prior = New-Object System.Collections.ArrayList
    foreach ($handler in $handlerList) {
        $path = [string](Invoke-CiipCommand { $handler.GetAttributeValue('path') })
        $verb = [string](Invoke-CiipCommand { $handler.GetAttributeValue('verb') })
        $names = @(([string](Invoke-CiipCommand { $handler.GetAttributeValue('modules') }) -split ',') | ForEach-Object { $_.Trim() })
        if (-not $path -or -not $verb) { throw '처리기 경로 또는 동작 조회 실패' }
        try { $processor = [string]$handler.GetAttributeValue('scriptProcessor') }
        catch { Add-CiipCommandResult -Display '$handler.GetAttributeValue(''scriptProcessor'')' -Errors $_; throw }
        $parts = $processor -split '\|', 2
        $program = if ($parts[0]) { $parts[0] } else { '없음' }
        $arguments = if ($parts.Count -gt 1 -and $parts[1]) { $parts[1] } else { '없음' }
        Add-CiipCommandResult -Display '$handler.GetAttributeValue(''scriptProcessor'')' `
            -Value @('(표시 속성: 실행 파일 경로와 인자)', "처리 프로그램: $program", "인자: $arguments")
        $isapiSsi = $processor -match '(?i)(^|[\\/])(ssinc|iis_ssi)\.dll(?:$|\|)' -and 'IsapiModule' -in $names
        $ssi = @($names | Where-Object { $SsiModules.ContainsKey($_) })
        $standardPath = $path -match '(?i)\.(stm|shtm|shtml)$'
        if ($ssi.Count -or $isapiSsi -or $standardPath) {
            $required = [string](Invoke-CiipCommand { $handler.GetAttributeValue('requireAccess') })
            $needed = if ($requires.ContainsKey($required)) { $requires[$required] } else { -1 }
            $condition = [string](Invoke-CiipCommand { $handler.GetAttributeValue('preCondition') })
            $available = $ssi.Count -eq 1 -and $names.Count -eq 1 -and $enabled.ContainsKey($ssi[0]) -and
                -not $enabled[$ssi[0]] -and -not $SsiModules[$ssi[0]]
            # A conventional static-file handler cannot process SSI directives.
            if (-not $ssi.Count -and -not $isapiSsi -and $names.Count -eq 1 -and $names[0] -eq 'StaticFileModule') {
                # The mapping still takes precedence over later matching handlers.
            } elseif ($available -and -not $condition -and $bits -ge 0 -and $needed -ge 0 -and
                    ($bits -band $needed) -eq $needed -and $path -match '^(?:\*\.[a-zA-Z0-9_-]+|[a-zA-Z0-9_./-]+)$') {
                $probePath = $path.Replace('*','ciip')
                $probeVerb = ($verb -split ',')[0].Trim()
                if ($probeVerb -eq '*') { $probeVerb = 'GET' }
                $masked = $false
                foreach ($previous in $prior) {
                    if ($probePath -like $previous.Path -and
                        ($previous.Verbs -contains '*' -or $previous.Verbs -contains $probeVerb)) { $masked = $true; break }
                }
                if (-not $masked) {
                    # 이미 열거한 처리기 개체에서 표시용 이름만 읽는다.
                    $mappingName = $null
                    try { $mappingName = Invoke-CiipCommand { $handler.GetAttributeValue('name') } } catch { }
                    if (!$mappingName) { $mappingName = '이름 확인 불가' }
                    if ($null -ne $Details) {
                        $Details.Add("- [$Scope] 활성 SSI 처리기 [$mappingName] 경로: $path, 모듈: $($ssi[0])")
                    }
                    return 'VULNERABLE'
                }
                $uncertain = $true
            } else { $uncertain = $true }
        }
        [void]$prior.Add(@{Path=$path; Verbs=@(($verb -split ',') | ForEach-Object {$_.Trim()})})
    }
    if ($uncertain) { return 'MANUAL' }
    return 'GOOD'
}

function Read-IisSsiState($manager, $siteName, $url, $ssiModules) {
    $display = "`$manager.GetWebConfiguration($(ConvertTo-CiipArgument $siteName), $(ConvertTo-CiipArgument $url))"
    try { $config = $manager.GetWebConfiguration($siteName,$url) }
    catch { Add-CiipCommandResult -Display $display -Value $null -Errors $_; throw }
    Add-CiipCommandResult -Display $display -Value (Format-CiipValue $config)
    try { $handlers = $config.GetSection('system.webServer/handlers') }
    catch { Add-CiipCommandResult -Display '$config.GetSection(''system.webServer/handlers'')' -Errors $_; throw }
    Add-CiipCommandResult -Display '$config.GetSection(''system.webServer/handlers'')' -Value (Format-CiipValue $handlers)
    try { $modules = $config.GetSection('system.webServer/modules') }
    catch { Add-CiipCommandResult -Display '$config.GetSection(''system.webServer/modules'')' -Errors $_; throw }
    Add-CiipCommandResult -Display '$config.GetSection(''system.webServer/modules'')' -Value (Format-CiipValue $modules)
    $state = Get-IisSsiMappingState $handlers $modules $ssiModules "$siteName$url" $activeMappings
    return [pscustomobject]@{Configuration=$config; State=$state}
}

$checked = 0
$active = 0
$activeMappings = [Collections.Generic.List[string]]::new()
$unknown = 0
$configError = $null
$manager = $null
try {
    $commandExecuted = '실행 없음: IIS 구성 조회 전 중단'
    $dll = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
    Invoke-CiipCommand { Add-Type -Path $dll -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
    try { $manager = New-Object Microsoft.Web.Administration.ServerManager }
    catch { Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_; throw }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    try { $hostConfig = $manager.GetApplicationHostConfiguration() }
    catch { Add-CiipCommandResult -Display '$manager.GetApplicationHostConfiguration()' -Errors $_; throw }
    Add-CiipCommandResult -Display '$manager.GetApplicationHostConfiguration()' -Value (Format-CiipValue $hostConfig)
    try { $global = $hostConfig.GetSection('system.webServer/globalModules').GetCollection() }
    catch { Add-CiipCommandResult -Display '$hostConfig.GetSection(''system.webServer/globalModules'').GetCollection()' -Errors $_; throw }
    Add-CiipCommandResult -Display '$hostConfig.GetSection(''system.webServer/globalModules'').GetCollection()' -Value (Format-CiipValue $global)
    if ($null -eq $global) { throw '네이티브 모듈 등록 조회 실패' }
    $ssiModules = @{ServerSideIncludeModule='등록 확인 필요'}
    foreach ($entry in $global) {
        $name = [string](Invoke-CiipCommand { $entry.GetAttributeValue('name') })
        $image = [string](Invoke-CiipCommand { $entry.GetAttributeValue('image') })
        if (-not $name -or -not $image) { throw '네이티브 모듈 정보 조회 실패' }
        if ($image -match '(?i)(^|[\\/])iis_ssi\.dll$') {
            $ssiModules[$name] = [string](Invoke-CiipCommand { $entry.GetAttributeValue('preCondition') })
        } elseif ($name -eq 'ServerSideIncludeModule') { $ssiModules[$name] = '등록 DLL 확인 필요' }
    }
    try { $hostLocations = $hostConfig.GetLocationPaths() }
    catch { Add-CiipCommandResult -Display '$hostConfig.GetLocationPaths()' -Errors $_; throw }
    Add-CiipCommandResult -Display '$hostConfig.GetLocationPaths()' -Value $hostLocations
    $sites = Read-CiipIisSites $manager
    foreach ($site in $sites) {
        $locations = @{}
        $prefix = $site.Name + '/'
        foreach ($loc in $hostLocations) {
            if ($loc.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)) {
                $locations['/' + $loc.Substring($prefix.Length)] = $true
            }
        }
        $paths = @{}
        $pending = New-Object System.Collections.Stack
        $apps = $site.Applications
        Add-CiipCommandResult -Display '$site.Applications' -Value $apps -Fields Path
        foreach ($app in $apps) {
            $directories = $app.VirtualDirectories
            Add-CiipCommandResult -Display '$app.VirtualDirectories' -Value $directories -Fields Path,PhysicalPath
            foreach ($virtual in $directories) {
                $url = ($app.Path.TrimEnd('/') + $virtual.Path).TrimEnd('/') + '/'
                $paths[$url] = [Environment]::ExpandEnvironmentVariables($virtual.PhysicalPath)
            }
        }
        if (-not $paths.ContainsKey('/')) { $unknown++ }
        foreach ($url in $paths.Keys) { $pending.Push(@{Url=$url; Physical=$paths[$url]}) }
        $inspected = @{}
        while ($pending.Count) {
            $entry = $pending.Pop()
            if (Test-CiipTemporaryPath $entry.Physical) { continue }
            $url = $entry.Url.TrimEnd('/')
            if (-not $url) { $url='/' }
            try {
                $mapping = Read-IisSsiState $manager $site.Name $url $ssiModules
                $config = $mapping.Configuration
                $state = $mapping.State
                $checked++
                $inspected[$url] = $true
                if ($state -eq 'VULNERABLE') { $active++ } elseif ($state -ne 'GOOD') { $unknown++ }
                if ($entry.Physical -notmatch '^[a-zA-Z]:[\\/]') { throw '로컬 실제 경로 확인 필요' }
                $physical = Invoke-CiipCommand { Get-Item -LiteralPath $entry.Physical -Force -ErrorAction Stop } `
                    -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $entry.Physical) -Force -ErrorAction Stop"
                if ($physical -isnot [IO.DirectoryInfo]) { throw '디렉터리 확인 필요' }
                for ($part=$physical; $null -ne $part; $part=$part.Parent) {
                    if (([int]$part.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { throw '재분석 지점 확인 필요' }
                }
                $webConfig = Join-Path $physical.FullName 'web.config'
                if (Invoke-CiipCommand { Test-Path -LiteralPath $webConfig -PathType Leaf -ErrorAction Stop } `
                    -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $webConfig) -PathType Leaf -ErrorAction Stop") {
                    try { $configPaths = $config.GetLocationPaths() }
                    catch { Add-CiipCommandResult -Display '$config.GetLocationPaths()' -Errors $_; throw }
                    Add-CiipCommandResult -Display '$config.GetLocationPaths()' -Value $configPaths
                    foreach ($loc in $configPaths) {
                        if ($loc -and $loc -ne '.') {
                            if ($loc -match '(^/|(^|/)\.\.(/|$)|[?*\\])') { $unknown++ }
                            else { $locations[$entry.Url + $loc.Trim('/')] = $true }
                        }
                    }
                }
                foreach ($child in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $physical.FullName -Directory -Force -ErrorAction Stop } `
                    -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $physical.FullName) -Directory -Force -ErrorAction Stop")) {
                    $childUrl = $entry.Url + $child.Name + '/'
                    if (-not $paths.ContainsKey($childUrl)) { $pending.Push(@{Url=$childUrl; Physical=$child.FullName}) }
                }
            } catch { $unknown++ }
        }
        foreach ($loc in $locations.Keys) {
            $url = $loc.TrimEnd('/')
            if (-not $url -or $inspected.ContainsKey($url)) { continue }
            try {
                $state = (Read-IisSsiState $manager $site.Name $url $ssiModules).State
                $checked++
                if ($state -eq 'VULNERABLE') { $active++ } elseif ($state -ne 'GOOD') { $unknown++ }
            } catch { $unknown++ }
        }
    }
} catch { $unknown++; $configError = $_.Exception.GetType().Name }
finally { if ($manager) { $manager.Dispose() } }
if ($active) {
    $finalResult='VULNERABLE'; $status='취약'; $summary='IIS 경로에 SSI 요청을 처리하는 유효한 모듈 매핑이 있습니다.'
} elseif ($checked -gt 0 -and $unknown -eq 0) {
    $finalResult='GOOD'; $status='양호'; $summary='확인한 모든 IIS 경로에서 활성 SSI 처리기 매핑이 없습니다.'
} else {
    $finalResult='MANUAL'; $status='수동진단'; $summary='사이트·응용 프로그램의 처리기 매핑 순서, 유효 모듈 및 조회하지 못한 설정을 확인하세요.'
}
$commandOutput = @(
    if (!$checked -and $unknown) { '- IIS 구성 경로: 확인 불가 (구성 조회 미완료)' }
    else { "- IIS 구성 경로: ${checked}개" }
    if (!$active -and $unknown) { '- 활성 SSI 매핑 경로: 확인 불가 (처리기 또는 경로 확인 필요)' }
    else { "- 활성 SSI 매핑 경로: ${active}개" }
    $activeMappings
    "- 추가 확인: ${unknown}건"
    if ($configError) { "- IIS 구성: 확인 불가 ($configError)" }
) -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '웹 서비스 내 SSI 사용을 제한하여 불법적인 데이터 접근을 차단하여 웹 서버의 보안을 강화하기 위함'
$threat = '웹 서비스 내 SSI 사용을 제한하지 않을 경우, 공격자가 SSI 기능을 이용하여 시스템 명령 실행 및 중요 파일 탈취 등 공격이 가능하며, 이를 통해 서버 시스템 침해, 데이터 유출 등이 발생할 위험이 존재함 SSI 공격 시 HTML 페이지에 스크립트를 삽입하거나 원격으로 코드를 실행하여 웹 서비스를 악용할 위험이 존재함'
$criteria_good = '웹 서비스 SSI 사용 설정이 비활성화되어 있는 경우'
$criteria_bad = '웹 서비스 SSI 사용 설정이 활성화되어 있는 경우'
$remediation = '웹 서비스 내 불필요한 SSI 사용 제한 설정'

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
