# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-10
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 불필요한 프록시 설정 제한
# @Description : 불필요한 프록시 설정(Reverse Proxy, Application Request Routing)을 제한하여 내부 네트워크 정보 노출 및 무단 접근을 방지합니다. 프록시가 활성화되면 공격자가 내부망 정보를 획득하거나 프록시 서버를 악용할 수 있는 보안 위협이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-10"
$ITEM_NAME = "불필요한 프록시 설정 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = ''
$commandOutput = ''
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IIS 프록시 구성과 대상 사이트의 전달 규칙 및 업무상 필요 여부를 확인하세요.'

# 네임스페이스가 붙은 web.config도 있으므로 요소 이름만 비교한다.
function Select-CiipNodes($Node, [string]$Path) {
    $query = (@($Path -split '/' | ForEach-Object { "*[local-name()='$_']" }) -join '/')
    foreach ($found in $Node.SelectNodes($query)) { $found }
}

function Read-CiipXml([string]$File) {
    $options = New-Object System.Xml.XmlReaderSettings
    $options.XmlResolver = $null
    $options.DtdProcessing = 'Prohibit'
    $stream = [IO.File]::OpenRead($File)
    try {
        $reader = [Xml.XmlReader]::Create($stream, $options)
        try {
            $document = New-Object System.Xml.XmlDocument
            $document.XmlResolver = $null
            $document.Load($reader)
        } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    return $document.DocumentElement
}

# configSource로 분리한 구역은 같은 폴더의 파일에서 읽는다.
function Resolve-CiipSection($Section, [string]$File) {
    if ($Section.GetAttribute('configProtectionProvider')) { throw '암호화된 구역' }
    $source = $Section.GetAttribute('configSource')
    if (!$source) { return $Section }
    if ($source -match '^[\\/]|:|\.\.') { throw '외부 구역 경로 확인 불가' }
    $external = Read-CiipXml ([IO.Path]::Combine([IO.Path]::GetDirectoryName($File), $source))
    if ($external.LocalName -cne $Section.LocalName) { throw '외부 설정 구역 이름 불일치' }
    return $external
}

# 설정 파일 하나에서 재작성 규칙, 주소표, 프록시, 서버 팜을 읽는다.
function Read-CiipProxyFile([string]$File) {
    $root = Read-CiipXml $File
    if ($root.LocalName -ne 'configuration') { throw '설정 파일 형식 확인 불가' }
    foreach ($web in @(Select-CiipNodes $root 'system.webServer') + @(Select-CiipNodes $root 'location/system.webServer')) {
        foreach ($proxy in (Select-CiipNodes $web 'proxy')) {
            [pscustomobject]@{ Kind = 'proxy'; File = $File; Name = ''; Section = 'proxy'; Enabled = $proxy.GetAttribute('enabled'); Type = ''; Url = ''; Match = ''; Inputs = '' }
        }
        foreach ($rewriteNode in (Select-CiipNodes $web 'rewrite')) {
            try { $rewrite = Resolve-CiipSection $rewriteNode $File }
            catch {
                [pscustomobject]@{ Kind = 'unread'; File = $File; Section = $rewriteNode.LocalName }

                continue
            }
            foreach ($mapsNode in (Select-CiipNodes $rewrite 'rewriteMaps')) {
                try { $mapSection = Resolve-CiipSection $mapsNode $File }
                catch {
                    [pscustomobject]@{ Kind = 'unread'; File = $File; Section = $mapsNode.LocalName }

                    continue
                }
                foreach ($map in (Select-CiipNodes $mapSection 'rewriteMap')) {
                    $values = @($map.GetAttribute('defaultValue')) + @(Select-CiipNodes $map 'add' | ForEach-Object { $_.GetAttribute('value') })
                    [pscustomobject]@{ Kind = 'map'; Values = $values; File = $File; Name = $map.GetAttribute('name'); Section = 'rewriteMaps'; Enabled = ''; Type = ''; Url = (@($values | Where-Object { $_ }) -join ' '); Match = ''; Inputs = '' }
                }
            }
            foreach ($name in 'rules','globalRules','outboundRules') {
                foreach ($rulesNode in (Select-CiipNodes $rewrite $name)) {
                    try { $ruleSection = Resolve-CiipSection $rulesNode $File }
                    catch {
                        [pscustomobject]@{ Kind = 'unread'; File = $File; Section = $rulesNode.LocalName }

                        continue
                    }
                    foreach ($rule in (Select-CiipNodes $ruleSection 'rule')) {
                        $action = Select-CiipNodes $rule 'action' | Select-Object -First 1
                        $match = Select-CiipNodes $rule 'match' | Select-Object -First 1
                        $conditions = @(Select-CiipNodes $rule 'conditions/add')
                        $type = if ($action) { $action.GetAttribute('type') }
                        [pscustomobject]@{
                            Kind = 'rule'; File = $File; Name = $rule.GetAttribute('name'); Section = $name
                            Enabled = $rule.GetAttribute('enabled'); Type = $(if ($type) { $type } else { 'None' })
                            Url = $(if (!$action) { '' } elseif ($name -eq 'outboundRules') { $action.GetAttribute('value') } else { $action.GetAttribute('url') })
                            Match = (@($(if ($match) { $match.GetAttribute('url') })) + @($conditions | ForEach-Object { $_.GetAttribute('pattern') })) -join ' '
                            Inputs = @($conditions | ForEach-Object { $_.GetAttribute('input') }) -join ' '
                        }
                    }
                }
            }
        }
    }
    foreach ($node in @(Select-CiipNodes $root 'system.net/defaultProxy') + @(Select-CiipNodes $root 'location/system.net/defaultProxy')) {
        try { $default = Resolve-CiipSection $node $File }
        catch {
            [pscustomobject]@{ Kind = 'unread'; File = $File; Section = $node.LocalName }

            continue
        }
        $proxy = Select-CiipNodes $default 'proxy' | Select-Object -First 1
        [pscustomobject]@{ Kind = 'default'; File = $File; Name = ''; Section = 'defaultProxy'; Enabled = $default.GetAttribute('enabled')
            Type = $(if ($proxy) { "usesystemdefault=$($proxy.GetAttribute('usesystemdefault'))" }); Url = $(if ($proxy) { $proxy.GetAttribute('proxyaddress') }); Match = ''; Inputs = '' }
    }
    foreach ($farm in (Select-CiipNodes $root 'webFarms/webFarm')) {
        $servers = @(Select-CiipNodes $farm 'server' | ForEach-Object { "$($_.GetAttribute('address')) (enabled=$(if ($_.GetAttribute('enabled')) { $_.GetAttribute('enabled') } else { '미지정' }))" })
        [pscustomobject]@{ Kind = 'farm'; File = $File; Name = $farm.GetAttribute('name'); Section = 'webFarms'; Enabled = $farm.GetAttribute('enabled'); Type = ''; Url = ($servers -join ', '); Match = ''; Inputs = '' }
    }
}

# 전달(다른 서버로 보냄), 로컬(같은 서버 안에서 주소만 바꿈), 확인 불가 중 하나를 돌려준다.
function Get-CiipRewriteTarget($Rule, $Maps) {
    $url = ([string]$Rule.Url).Trim()
    # 치환 결과가 항상 http 또는 https인 경우에만 전달로 확정한다.
    if ($url -match '^([^/?#]+)://(.*)$') {
        $scheme = $Matches[1]
        $rest = $Matches[2]
        if ($scheme -eq '{C:1}') {
            # 요청 주소의 스킴을 그대로 쓰는 규칙이다.
            if ($Rule.Inputs -ne '{CACHE_URL}' -or $Rule.Match -notmatch ' \^\(https\?\)://$') { return '확인 불가' }
        } elseif ($scheme -match '^\{([^:{}]+):.+\}$') {
            $values = $Maps[$Matches[1]]
            if (!$values -or @($values | Where-Object { $_ -notmatch '^https?$' }).Count) { return '확인 불가' }
        } elseif ($scheme -eq 'http{R:1}') {
            if ($Rule.Match -notmatch '^\^?\(s\?\)') { return '확인 불가' }
        } elseif ($scheme -notmatch '^https?$') { return '확인 불가' }
        $authority = ($rest -split '[/#?]', 2)[0]
        $parsed = $null
        # 호스트가 변수이면 값은 요청마다 달라도 다른 주소로 보내는 규칙이다.
        if ($authority -match '\{[^{}]+\}') { return '전달' }
        if (!$authority -or ![uri]::TryCreate("http://$authority/", [UriKind]::Absolute, [ref]$parsed) -or !$parsed.Host) { return '확인 불가' }
        return '전달'
    }
    if ($url -match '^https?:' -or $url -match '^h(?:t(?:t(?:p(?:s)?)?)?)?\{') { return '확인 불가' }
    if ($url -notmatch '^\{') { return '로컬' }
    while ($url -match '^\{(?:ToLower|UrlEncode|UrlDecode):(?=\{)') { $url = $url -replace '^\{\w+:(?=\{)', '' }
    if ($url -match '^\{R:\d') { if ($Rule.Match -match 'http|:/') { return '확인 불가' } else { return '로컬' } }
    if ($url -match '^\{C:\d') {
        if ($Rule.Match -match 'http|:/' -or $Rule.Inputs -match 'CACHE_URL|QUERY_STRING|\{HTTP_(?!HOST\})') { return '확인 불가' }
        return '로컬'
    }
    if ($url -match '^\{(REQUEST_URI|UNENCODED_URL|URL|PATH_INFO|REQUEST_FILENAME|SCRIPT_NAME|SCRIPT_FILENAME|PATH_TRANSLATED)\}') { return '로컬' }
    if ($url -match '^\{([^{}:]+):' -and $Maps.ContainsKey($Matches[1]) -and !($Maps[$Matches[1]] -match '://')) { return '로컬' }
    return '확인 불가'
}

$arr = @()
$arrState = '확인 불가'
$unread = @()
$files = [Collections.Generic.List[string]]::new()
try {
    try {
        $loaded = Import-Module WebAdministration -ErrorAction Stop
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $loaded
    } catch {
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $null -Errors $_
        throw
    }
    $modules = @(Invoke-CiipCommand { Get-WebGlobalModule -ErrorAction Stop } -Fields Name,Image)
    $names = @($modules | ForEach-Object { [string]$_.Name })
    $arr = @($modules | Where-Object {
        $_.Name -match '^ApplicationRequestRouting(?:_x(?:64|86))?$' -or
        ($_.Image -split '[\\/]')[-1] -eq 'requestRouter.dll'
    })
    $commandOutput = "- 전역 모듈: $($modules.Count)개`n- ARR 모듈: $($arr.Count)개"
    foreach ($module in $modules) {
        $label = if ($module.Name) { $module.Name } else { '이름 확인 불가' }
        $commandOutput += "`n- 전역 모듈 [$label] ARR: $(if ($module -in $arr) { '예' } elseif ($module.Name -and $module.Image) { '아니요' } else { '확인 불가' })"
    }
    if ($arr.Count) {
        $property = Invoke-CiipCommand { Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop } -Fields Value
        $arrState = if ($property.Value -isnot [bool]) { '확인 불가' } elseif ($property.Value) { '켜짐' } else { '꺼짐' }
        $commandOutput += "`n- ARR 프록시: $arrState"
    } elseif ($modules.Count -gt 0 -and '' -notin $names) { $arrState = '미설치' }
} catch {
    $arrState = '확인 불가'
    if ($commandOutput) { $commandOutput += "`n" }
    $commandOutput += "- IIS 프록시: 조회 실패 ($($_.Exception.GetType().Name))"
}

# 서버 전체 설정 파일. 공유 구성을 쓰면 실제 파일은 redirection.config가 가리킨다.
$systemFolder = if ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess) { 'Sysnative' } else { 'System32' }
$configFolder = [IO.Path]::Combine([string]$env:windir, $systemFolder, 'inetsrv', 'config')
try {
    $redirection = [IO.Path]::Combine($configFolder, 'redirection.config')
    if ([IO.File]::Exists($redirection)) {
        $shared = Invoke-CiipCommand { Read-CiipXml $redirection | ForEach-Object { Select-CiipNodes $_ 'configurationRedirection' } | ForEach-Object { [pscustomobject]@{ Enabled = $_.GetAttribute('enabled'); Path = $_.GetAttribute('path') } } } `
            -Display "configurationRedirection [$redirection]" -Fields Enabled,Path
        if ($shared -and $shared.Enabled -in 'true','1') {
            $commandOutput += "`n- 공유 구성 폴더: $($shared.Path)"
            $configFolder = [Environment]::ExpandEnvironmentVariables([string]$shared.Path)
        }
    }
} catch { $unread += "$redirection 확인 불가" }
$files.Add([IO.Path]::Combine($configFolder, 'applicationHost.config'))
foreach ($framework in 'Framework','Framework64') {
    foreach ($version in 'v2.0.50727','v4.0.30319') {
        foreach ($name in 'machine.config','web.config') {
            $file = [IO.Path]::Combine([string]$env:windir, 'Microsoft.NET', $framework, $version, 'Config', $name)
            if ([IO.File]::Exists($file)) { $files.Add($file) }
        }
    }
}
# 사이트, 하위 앱, 가상 디렉터리의 실제 폴더 아래에 있는 모든 web.config.
$folders = [ordered]@{}
$places = @()
try {
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,PhysicalPath)
    if (!$sites.Count) { $commandOutput += "`n- 사이트: 없음" }
    $places = @($sites | ForEach-Object { [pscustomobject]@{ Label = "사이트 $($_.Name)"; Path = [string]$_.PhysicalPath } })
} catch { $unread += '사이트 목록 조회 실패' }
try {
    $places += @(Invoke-CiipCommand { Get-WebApplication -ErrorAction Stop } -Fields Path,PhysicalPath | ForEach-Object { [pscustomobject]@{ Label = "앱 $($_.Path)"; Path = [string]$_.PhysicalPath } })
} catch { $unread += '앱 목록 조회 실패' }
try {
    $places += @(Invoke-CiipCommand { Get-WebVirtualDirectory -ErrorAction Stop } -Fields Path,PhysicalPath | ForEach-Object { [pscustomobject]@{ Label = "가상 디렉터리 $($_.Path)"; Path = [string]$_.PhysicalPath } })
} catch { $unread += '가상 디렉터리 목록 조회 실패' }
foreach ($place in $places) {
    try {
        $folder = [Environment]::ExpandEnvironmentVariables($place.Path)
        if ($folder -notmatch '^(?:[A-Za-z]:[\\/]|/(?!/))' -or $folder -match '[?]|://') {
            $unread += "$($place.Label) 폴더 확인 불가 ($(if ($folder) { $folder } else { '경로 없음' }))"
        } elseif ($folders.Contains($folder)) { $folders[$folder] += ", $($place.Label)" }
        else { $folders[$folder] = $place.Label }
    } catch { $unread += "$($place.Label) 폴더 확인 불가" }
}
foreach ($folder in @($folders.Keys)) {
    $commandOutput += "`n- 점검 폴더: $folder ($($folders[$folder]))"
    $query = "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $folder) -Filter web.config -Recurse -Force"
    try {
        $entries = @(Get-ChildItem -LiteralPath $folder -Filter web.config -Recurse -Force -ErrorAction Continue 2>&1)
        Add-CiipCommandResult -Display $query -Value $entries -Fields FullName
        foreach ($entry in $entries) {
            if ($entry -is [System.Management.Automation.ErrorRecord]) {
                if ($entry.Exception -is [System.Management.Automation.ItemNotFoundException]) { $commandOutput += " 폴더 없음" }
                else { $unread += "$folder 일부 폴더 조회 실패" }
            } elseif (!$entry.PSIsContainer -and $entry.FullName -notin $files) { $files.Add($entry.FullName) }
        }
    } catch {
        Add-CiipCommandResult -Display $query -Errors $_
        $unread += "$folder 조회 실패"
    }
}

$settings = @()
$readFiles = 0
foreach ($file in $files) {
    try {
        $settings += @(Invoke-CiipCommand { Read-CiipProxyFile $file } -Display "[xml] 프록시·재작성 설정 읽기 $file" -Fields Kind,Name,Section,Enabled,Type,Url)
        $readFiles++
        $commandOutput += "`n- 읽은 설정 파일: $file"
    } catch { $unread += "$file 읽기 실패 ($($_.Exception.GetBaseException().GetType().Name))" }
}
$maps = @{}
foreach ($map in @($settings | Where-Object { $_.Kind -eq 'map' })) { $maps[$map.Name] = [array]$maps[$map.Name] + $map.Values }
$forward = 0
$defaultProxy = 0
$siteProxy = 0
foreach ($setting in $settings) {
    $off = $setting.Enabled -in 'false','0'
    $enabledText = if ($setting.Enabled) { $setting.Enabled } else { '미지정' }
    switch ($setting.Kind) {
        'unread' { $unread += "$($setting.File) 구역 $($setting.Section) 읽기 실패" }
        'proxy' {
            if ($setting.Enabled -in 'true','1') { $siteProxy++ }
            $commandOutput += "`n- 참고 [$($setting.File)] 서버 프록시(proxy): enabled=$enabledText"
        }
        'map' { $commandOutput += "`n- 참고 [$($setting.File)] 주소표 $($setting.Name): $(if ($setting.Url) { $setting.Url } else { '값 없음' })" }
        'farm' { $commandOutput += "`n- 참고 [$($setting.File)] 서버 팜 $($setting.Name): $(if ($setting.Url) { $setting.Url } else { '서버 없음' }), enabled=$enabledText" }
        'default' {
            $label = '참고 '
            if (!$off -and $setting.Url) { $defaultProxy++; $label = '' }
            $commandOutput += "`n- ${label}[$($setting.File)] 기본 프록시(defaultProxy): 주소 $(if ($setting.Url) { $setting.Url } else { '없음' }), enabled=$enabledText$(if ($setting.Type) { ", $($setting.Type)" })"
        }
        'rule' {
            $target = if ($setting.Section -eq 'outboundRules' -or $off -or $setting.Type -ne 'Rewrite') { '' } else { Get-CiipRewriteTarget $setting $maps }
            $text = "[$($setting.File)] $($setting.Name) ($($setting.Section)): 종류 $($setting.Type), 주소 $(if ($setting.Url) { $setting.Url } else { '없음' }), enabled=$enabledText"
            if ($target -eq '전달') { $forward++; $commandOutput += "`n- 전달 규칙 $text" }
            elseif ($target -eq '확인 불가') { $unread += "규칙 $($setting.Name)의 전달 대상 확인 불가"; $commandOutput += "`n- 대상 확인 필요 규칙 $text" }
            else { $commandOutput += "`n- 참고 재작성 규칙 $text" }
        }
    }
}
$unread = @($unread | Select-Object -Unique)
$scopeText = if ($unread.Count) { ' (확인한 범위)' } else { '' }
$forwardText = if ($readFiles) { "${forward}개$scopeText" } else { '확인 불가' }
$proxyText = if ($readFiles) { "${defaultProxy}개$scopeText" } else { '확인 불가' }
$commandOutput += "`n- 켜져 있는 전달 규칙: $forwardText`n- 주소가 지정된 기본 프록시: $proxyText`n- 확인하지 못한 것: $(if ($unread.Count) { $unread -join '; ' } else { '없음' })"

$on = $arr.Count -and ($arrState -eq '켜짐' -or ($arrState -eq '꺼짐' -and $siteProxy))
$inactive = !$on -and $arrState -in '꺼짐','미설치'
if ($inactive -and $forward) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = "IIS 프록시 기능은 $arrState 상태이지만 다른 서버로 전달하는 규칙이 남아 있습니다. 사용하지 않는 규칙을 제거하세요."
} elseif ($on -and !$forward -and !$unread.Count) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = 'IIS 프록시 기능이 켜져 있지만 이를 사용하는 전달 규칙이 없습니다. 프록시 기능을 끄세요.'
} elseif ($on -and $forward) {
    $summary = 'IIS 프록시 기능이 켜져 있고 전달 규칙이 있습니다. 표시된 전달 대상이 업무에 필요한지 확인하세요.'
} elseif ($arrState -eq '확인 불가') {
    $summary = 'IIS 프록시 기능의 상태를 확인하지 못했습니다. 프록시 사용 여부와 전달 규칙을 확인하세요.'
} elseif ($defaultProxy) {
    $summary = '.NET 기본 프록시에 주소가 지정되어 있습니다. 표시된 주소가 업무에 필요한지 확인하세요.'
} elseif ($unread.Count) {
    $summary = '일부 설정 파일이나 전달 대상을 확인하지 못했습니다. 표시된 항목에 불필요한 프록시 설정이 있는지 확인하세요.'
} elseif ($siteProxy) {
    $summary = 'IIS 프록시 모듈은 없지만 프록시를 켜는 설정이 남아 있습니다. 필요한 설정인지 확인하세요.'
} elseif ($inactive) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = 'IIS 프록시 기능이 없거나 꺼져 있고, 남아 있는 전달 규칙과 기본 프록시 주소가 없습니다.'
}

# 가이드라인 변수
$purpose = '불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함'
$threat = '불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함'
$criteria_good = '불필요한 Proxy 설정을 제한한 경우'
$criteria_bad = '불필요한 Proxy 설정을 제한하지 않은 경우'
$remediation = '불필요한 Proxy 설정 존재 여부 점검 및 제한 설정'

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
