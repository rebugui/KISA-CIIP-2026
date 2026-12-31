# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-05
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 지정하지 않은 CGI/ISAPI 실행 제한
# @Description : 지정하지 않은 디렉토리에서의 CGI/ISAPI 실행을 제한하여 웹쉘(Web Shell) 공격 등 악의적인 코드 실행을 방지합니다. CGI/ISAPI 프로그램의 무제한 실행은 악성 코드 업로드 및 시스템 장악으로 이어질 수 있는 심각한 보안 위협입니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-05"
$ITEM_NAME = "지정하지 않은 CGI/ISAPI 실행 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Test-IisProcessorUnset($handler) {
    $processor = [string]$handler.scriptProcessor
    Add-CiipCommandResult -Display '[string]$handler.scriptProcessor' -Value $processor
    return !$processor
}

function Test-IisRootMapping($handlers, $modules, $openNames) {
    $access = [string]$handlers.accessPolicy
    if ($access -match '^\d+$') {
        $bits = [int]$access
        if (($bits -band 4) -eq 0 -or ($bits -band (-bnot 535)) -ne 0) { return $false }
    } else {
        $parts = @($access -split ',' | ForEach-Object { $_.Trim() })
        if ('Execute' -notin $parts -or @($parts | Where-Object { $_ -notin 'Read','Write','Source','Script','Execute' }).Count) { return $false }
    }
    $enabled = @{}
    foreach ($m in $modules.Collection) {
        if ($m.name -and [string]$m.preCondition -in '','classicMode') { $enabled[[string]$m.name]=$true }
    }
    $prior = @()
    foreach ($h in $handlers.Collection) {
        $pattern = [string]$h.path
        if (!$pattern -or !$h.verb) { return $false }
        $moduleName = [string]$h.modules
        if ($openNames.ContainsKey($moduleName) -and $enabled.ContainsKey($moduleName) -and
            $pattern -match '^\*(?:\.[a-zA-Z0-9_-]+)?$' -and [string]$h.verb -eq '*' -and
            [string]$h.requireAccess -in 'Execute','4' -and [string]$h.resourceType -in 'File','0' -and
            [string]$h.preCondition -in '','classicMode' -and (Test-IisProcessorUnset $h)) {
            $probe = $pattern.Replace('*','ciip')
            if (!@($prior | Where-Object { $probe -like $_ }).Count) { return $pattern }
        }
        if ($pattern -notmatch '^[*a-zA-Z0-9._/-]+$') { return $false }
        $prior += $pattern
    }
    return $false
}

$commandExecuted = ''
$evidence = New-Object 'System.Collections.Generic.List[string]'
$review = $false
$violation = $false
$stage = '서버 전역 모듈 조회'
try {
    $modules = @(Invoke-CiipCommand { Get-WebGlobalModule -ErrorAction Stop } -Fields Name,Image,preCondition)
    if (!$modules.Count) { throw 'Empty module inventory' }
    $known = @{}
    $openNames = @{}
    $classicDenied = $true
    $cgi = $false
    $isapi = $false
    $fast = $false
    foreach ($module in $modules) {
        $name = [string]$module.Name
        $image = ([string]$module.Image -split '[\\/]')[-1]
        if ($name) { $evidence.Add("- 서버 전역 모듈 이름: $name") }
        if (!$name -or !$image) { $review = $true; $evidence.Add('- 전역 모듈: 이름 또는 이미지 누락') }
        if ($name -and [string]$module.preCondition -in '','classicMode') {
            if ($image -eq 'cgi.dll') { $known[$name] = 'notListedCgisAllowed' }
            if ($image -eq 'isapi.dll') { $known[$name] = 'notListedIsapisAllowed' }
        }
        if ($name -eq 'CgiModule' -or $image -eq 'cgi.dll') { $cgi = $true }
        if ($name -eq 'IsapiModule' -or $image -eq 'isapi.dll') { $isapi = $true }
        if ($name -eq 'FastCgiModule' -or $image -eq 'iisfcgi.dll') { $fast = $true }
    }
    $evidence.Add("- 서버 전역 모듈: $($modules.Count)개")
    $evidence.Add("- CGI: $(if ($cgi) { '등록' } else { '미등록' })")
    $evidence.Add("- ISAPI: $(if ($isapi) { '등록' } else { '미등록' })")
    $evidence.Add("- FastCGI: $(if ($fast) { '등록' } else { '미등록' })")
    if ($cgi -or $isapi) {
        $stage = '서버 ISAPI/CGI 제한 조회'
        $section = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/isapiCgiRestriction' -ErrorAction Stop } `
            -Fields notListedCgisAllowed,notListedIsapisAllowed,Collection -Nested @{Collection='allowed','path'}
        if (!$section) { throw 'Missing restriction section' }
        $flags = @{notListedCgisAllowed=$cgi;notListedIsapisAllowed=$isapi}
        foreach ($flag in $flags.Keys) {
            if (!$flags[$flag]) { continue }
            $kind = if ($flag -eq 'notListedCgisAllowed') { 'CGI' } else { 'ISAPI' }
            $value = [string]$section.$flag
            if ($value -in 'true','1') {
                $classicDenied = $false
                foreach ($n in $known.Keys) { if ($known[$n] -eq $flag) { $openNames[$n]=$true } }
                $evidence.Add("- 미등록 $kind 실행: 허용")
            } elseif ($value -in 'false','0') {
                $evidence.Add("- 미등록 $kind 실행: 차단")
            } else {
                $review = $true
                $evidence.Add("- 미등록 $kind 실행: 확인 불가")
            }
        }
        if ($null -eq $section.Collection) { throw 'Missing restriction collection' }
        $allowed = 0
        foreach ($entry in $section.Collection) {
            if ([string]$entry.allowed -in 'true','1') {
                $allowed++
                if ($entry.path) { $evidence.Add("- 서버 명시적 허용 경로: $($entry.path)") }
            }
            elseif ([string]$entry.allowed -notin 'false','0') { $review = $true; $evidence.Add('- 목록 항목 실행 허용 여부: 확인 불가') }
            if (![string]$entry.path) { $review = $true; $evidence.Add('- 목록 항목 실행 경로: 확인 불가') }
        }
        $evidence.Add("- 명시적 허용 항목: ${allowed}개")
        if ($allowed) { $review = $true; $classicDenied = $false }
    }
    if ($fast) {
        $stage = '서버 FastCGI 애플리케이션 조회'
        $section = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/fastCgi' -ErrorAction Stop } -Fields Collection
        if (!$section -or $null -eq $section.Collection) { throw 'Missing FastCGI collection' }
        $count = $section.Collection.Count
        $evidence.Add("- FastCGI 등록 애플리케이션: ${count}개")
        # 사이트·애플리케이션·디렉터리의 FastCGI 매핑은 서버 목록과 다를 수 있다.
        $review = $true
        $evidence.Add('- 사이트 및 하위 경로의 유효 FastCGI 등록·처리기 매핑: 확인 필요')
    }
    if ($cgi -or $isapi -or $fast) {
        $stage = 'IIS 사이트 및 애플리케이션 풀 조회'
        $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,applicationPool,PhysicalPath,State)
        $pools = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/applicationPools' -ErrorAction Stop } `
            -Fields Collection -Nested @{Collection='name','managedPipelineMode'}
        if (!$sites.Count -or $null -eq $pools.Collection) { throw 'Missing sites or pools' }
        foreach ($site in $sites) {
            $name = [string]$site.Name
            if (!$name) { $review = $true; continue }
            $apps = @([pscustomobject]@{Path='/';ApplicationPool=$site.applicationPool})
            try { $apps += @(Invoke-CiipCommand { Get-WebApplication -Site $name -ErrorAction Stop } `
                -Display "Get-WebApplication -Site $(ConvertTo-CiipArgument $name) -ErrorAction Stop" -Fields Path,ApplicationPool,PhysicalPath) }
            catch { $review = $true; $evidence.Add("- [$name] 하위 애플리케이션: 조회 실패") }
            foreach ($app in $apps) {
                $location = "$name$($app.Path)".TrimEnd('/')
                try {
                    if (!$app.Path -or !$app.ApplicationPool) { throw 'Missing application or pool' }
                    $pool = @($pools.Collection | Where-Object { $_.name -eq $app.ApplicationPool })
                    if ($pool.Count -ne 1) { throw 'Missing pool configuration' }
                    $pipeline = [string]$pool[0].managedPipelineMode
                    $classic = $pipeline -in 'Classic','1'
                    $evidence.Add("- [$location] 풀: $($app.ApplicationPool)")
                    $evidence.Add("- [$location] 파이프라인: $pipeline")
                    if (!$classic -or !$classicDenied) { $review = $true }
                    $handlerFields = @{Collection='name','path','verb','modules','requireAccess','resourceType','preCondition'}
                    $atLocation = "Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(ConvertTo-CiipArgument $location)"
                    $handlers = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $location -Filter 'system.webServer/handlers' -ErrorAction Stop } `
                        -Display "$atLocation -Filter 'system.webServer/handlers' -ErrorAction Stop" -Fields accessPolicy,Collection -Nested $handlerFields
                    # The site root web.config can override the handler access policy.
                    $folder = [Environment]::ExpandEnvironmentVariables([string]$(if ($app.Path -eq '/') { $site.PhysicalPath } else { $app.PhysicalPath }))
                    if ($folder) { $configFile = Join-Path $folder 'web.config' }
                    if ($folder -and (Invoke-CiipCommand { Test-Path -LiteralPath $configFile -ErrorAction SilentlyContinue } `
                        -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $configFile) -ErrorAction SilentlyContinue")) {
                        $sitePath = "MACHINE/WEBROOT/APPHOST/$location"
                        $handlers = Invoke-CiipCommand { Get-WebConfiguration -PSPath $sitePath -Filter 'system.webServer/handlers' -ErrorAction Stop } `
                            -Display "Get-WebConfiguration -PSPath $(ConvertTo-CiipArgument $sitePath) -Filter 'system.webServer/handlers' -ErrorAction Stop" -Fields accessPolicy,Collection -Nested $handlerFields
                    }
                    $effective = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $location -Filter 'system.webServer/modules' -ErrorAction Stop } `
                        -Display "$atLocation -Filter 'system.webServer/modules' -ErrorAction Stop" -Fields Collection -Nested @{Collection='name','preCondition'}
                    if ($null -eq $handlers.Collection -or $null -eq $effective.Collection) { throw 'Missing effective configuration' }
                    $evidence.Add("- [$location] 유효 처리기: $($handlers.Collection.Count)개")
                    $evidence.Add("- [$location] 모듈: $($effective.Collection.Count)개")
                    foreach ($handler in $handlers.Collection) {
                        $evidence.Add("- [$location] 처리기 이름: $(if ($handler.name) { $handler.name } else { '확인 불가' }), 경로: $(if ($handler.path) { $handler.path } else { '확인 불가' })")
                    }
                    foreach ($module in $effective.Collection) {
                        $evidence.Add("- [$location] 모듈 이름: $(if ($module.name) { $module.name } else { '확인 불가' })")
                    }
                    if ($classic -and $openNames.Count -and $app.Path -eq '/' -and [string]$site.State -eq 'Started') {
                        $wildcard = Test-IisRootMapping $handlers $effective $openNames
                        if ($wildcard -and [string](Invoke-CiipCommand { Get-WebAppPoolState -Name $app.ApplicationPool -ErrorAction Stop } `
                            -Display "Get-WebAppPoolState -Name $(ConvertTo-CiipArgument $app.ApplicationPool) -ErrorAction Stop" -Fields Value).Value -eq 'Started') {
                            $violation = $true
                            $evidence.Add("- [$location] 활성 Classic 풀 사이트 루트 매핑: $wildcard (Execute 허용, 처리 프로그램 미지정)")
                        }
                    }
                } catch { $review = $true; $evidence.Add("- [$location] 풀 또는 유효 매핑: 확인 불가 ($($_.Exception.GetType().Name))") }
            }
        }
    }

} catch {
    $review = $true
    $evidence.Add("- ${stage}: 실패 또는 불완전한 설정 ($($_.Exception.GetType().Name))")
}
if ($violation) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '활성 Classic 사이트 루트에서 지정되지 않은 CGI/ISAPI 파일의 와일드카드 실행을 허용하는 매핑을 확인했습니다.'
} elseif ($review) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '서버 모듈·제한 정책과 허용된 프로그램의 사이트별 처리기 매핑 및 실행 가능 디렉터리를 확인하십시오.'
} else {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '서버 전역 모듈 및 등록된 실행 정책에서 허용된 CGI/ISAPI 프로그램이 확인되지 않았습니다.'
}
$commandOutput = $evidence -join "`n"

# lib를 통한 결과 저장
$purpose = 'CGI 스크립트를 정해진 디렉터리에서만 실행되도록하여 악의적인 파일의 업로드 및 실행을 방지하기 위함'
$threat = '게시판이나 자료실과 같이 업로드되는 파일이 저장되는 디렉터리에 CGI 스크립트가 실행 가능한 경우 악의적인 파일을 업로드하고 이를 실행하여 시스템의 중요 정보가 노출될 수 있으며 침해 사고의 경로로 이용될 위험이 존재함'
$criteria_good = 'CGI 스크립트를 사용하지 않거나 CGI 스크립트가 실행 가능한 디렉터리를 제한한 경우'
$criteria_bad = 'CGI 스크립트를 사용하고 CGI 스크립트가 실행 가능한 디렉터리를 제한하지 않은 경우'
$remediation = 'CGI 스크립트를 정해진 디렉터리 내에서만 실행할 수 있도록 설정'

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
