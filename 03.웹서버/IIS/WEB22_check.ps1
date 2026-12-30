# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-22
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 하
# @Title       : 에러 페이지 관리
# @Description : 기본 에러 페이지(Default Error Pages)를 커스텀 페이지로 변경하여 서버 내부 구조 및 정보 노출을 방지합니다. 기본 에러 페이지 사용 시 서버 버전, 경로 등 민감한 정보가 노출될 수 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-22"
$ITEM_NAME = "에러 페이지 관리"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Format-IisErrorPath($Value) {
    if ($Value -isnot [string] -or $Value -notmatch '^\s*[a-z][a-z0-9+.-]*://') { return $Value }
    $uri = $null
    if (![Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri)) { return '(주소 해석 실패, 원문 생략)' }
    $userInfo = if ($uri.UserInfo) { '있음 (생략)' } else { '없음' }
    $query = if ($uri.Query) { '있음 (생략)' } else { '없음' }
    return "절대 주소 (Scheme: $($uri.Scheme), IdnHost: $($uri.IdnHost), Port: $($uri.Port), UserInfo: $userInfo, 쿼리: $query)"
}

# 판정에는 원래 IIS 개체를 전달하고 기록용 사본에서만 주소를 처리한다.
function Read-IisErrorSection([string]$PSPath, [string]$Location) {
    $params = @{ PSPath=$PSPath; Filter='system.webServer/httpErrors'; ErrorAction='Stop' }
    $display = "Get-WebConfiguration -PSPath $(ConvertTo-CiipArgument $PSPath)"
    if ($PSBoundParameters.ContainsKey('Location')) {
        $params.Location = $Location
        $display += " -Location $(ConvertTo-CiipArgument $Location)"
    }
    $display += " -Filter 'system.webServer/httpErrors' -ErrorAction Stop"
    try { $section = Get-WebConfiguration @params }
    catch { Add-CiipCommandResult -Display $display -Errors $_; throw }

    $fields = 'errorMode','existingResponse','defaultResponseMode','defaultPath','Collection'
    $mappingFields = 'statusCode','subStatusCode','responseMode','path','prefixLanguageFilePath'
    try {
        $records = foreach ($item in $section) {
            $rules = $item.Collection
            if ($null -ne $rules) {
                $rules = @(foreach ($rule in $rules) {
                    [pscustomobject]@{
                        statusCode = $rule.statusCode
                        subStatusCode = $rule.subStatusCode
                        responseMode = $rule.responseMode
                        path = Format-IisErrorPath $rule.path
                        prefixLanguageFilePath = Format-IisErrorPath $rule.prefixLanguageFilePath
                    }
                })
            }
            [pscustomobject]@{
                errorMode = $item.errorMode
                existingResponse = $item.existingResponse
                defaultResponseMode = $item.defaultResponseMode
                defaultPath = Format-IisErrorPath $item.defaultPath
                Collection = $rules
            }
        }
        Add-CiipCommandResult -Display $display -Value $records -Fields $fields -Nested @{Collection=$mappingFields}
    } catch { Add-CiipCommandResult -Display $display -Errors $_ }
    return ,$section
}

# 정적 파일 본문은 출력하지 않는다. 언어별 상대 매핑의 실제 응답은 운영자가 확인한다.
function Test-IisErrorFile($mode, [string]$path, [string]$prefix) {
    if ("$mode" -notin 'File','0' -or !$path) { return 'MANUAL: 정적 오류 파일 미확인' }
    $path = [Environment]::ExpandEnvironmentVariables($path)
    if ($prefix -and ![IO.Path]::IsPathRooted($path)) {
        return 'MANUAL: prefixLanguageFilePath 언어별 상대 파일의 실제 응답 확인 필요'
    }
    if (![IO.Path]::IsPathRooted($path) -or $path -match '^[/\\]{2}|%[^%]+%') {
        return 'MANUAL: 로컬 절대 파일 경로 미확인'
    }
    if ($env:OS -eq 'Windows_NT' -and ($path -notmatch '^[a-z]:[\\/]' -or $path.Substring(2).Contains(':'))) {
        return 'MANUAL: 로컬 드라이브의 일반 파일 확인 필요'
    }
    $stream = $null
    $readDisplay = $null
    try {
        $file = Invoke-CiipCommand { Get-Item -LiteralPath $path -ErrorAction Stop } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
        if ($file -isnot [IO.FileInfo] -or $file.Length -le 0 -or $file.Length -gt 65536) {
            return 'MANUAL: 정적 파일 형식 또는 전체 본문 검토 필요'
        }
        if ($env:OS -eq 'Windows_NT' -and (Invoke-CiipCommand { ([IO.DriveInfo]::new($file.Directory.Root.FullName)).DriveType } -Display "([IO.DriveInfo]::new($(ConvertTo-CiipArgument $file.Directory.Root.FullName))).DriveType") -ne 'Fixed') {
            return 'MANUAL: 로컬 고정 디스크 확인 필요'
        }
        $node = $file
        while ($node) {
            $attrs = $node.Attributes
            Add-CiipCommandResult -Display "`$node.Attributes ($($node.FullName))" -Value $attrs
            if (([int]$attrs -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) { return 'MANUAL: 재분석 지점의 실제 대상 확인 필요' }
            if ($node -is [IO.FileInfo]) { $node = $node.Directory } else { $node = $node.Parent }
        }
        $readDisplay = "[IO.File]::OpenRead($(ConvertTo-CiipArgument $file.FullName))"
        $stream = [IO.File]::OpenRead($file.FullName)
        Add-CiipCommandResult -Display $readDisplay -Value (Format-CiipValue $stream)
        $readDisplay = '$reader.ReadBlock($buffer, 0, 65537)'
        $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false,$true), $true)
        $buffer = New-Object 'char[]' 65537
        $count = $reader.ReadBlock($buffer,0,$buffer.Length)
        Add-CiipCommandResult -Display $readDisplay -Value $count
        $readDisplay = $null
        if ($count -eq $buffer.Length) { return 'MANUAL: 전체 본문 검토 필요' }
        $body = [string]::new($buffer,0,$count)
        if ($body -match 'Microsoft-IIS/[0-9]+\.[0-9]+') { return 'VULNERABLE: 오류 파일 본문에 IIS 버전 표기 확인' }
        # 본문 전체가 일반 안내 문구인 경우에만 자동 양호로 판정한다.
        if ($body.Trim() -match '^(Service unavailable|Page not found|Not found|Internal server error|Access denied|서비스를 이용할 수 없습니다|페이지를 찾을 수 없습니다)[.!]?$') {
            return 'GOOD: 정적 오류 파일의 일반 안내 문구 확인'
        }
        return 'MANUAL: 정적 오류 파일 본문의 중요정보 노출 여부 확인 필요'
    } catch {
        if ($readDisplay) { Add-CiipCommandResult -Display $readDisplay -Value $null -Errors $_ }
        return "MANUAL: 오류 파일 읽기 실패 ($($_.Exception.GetType().Name))"
    }
    finally { if ($stream) { $stream.Dispose() } }
}

# A child web.config can replace the effective error response without creating an IIS application.
# Keep the result manual unless every reachable child path can be inspected within a small bound.
function Test-IisChildErrorScope([string]$physicalPath) {
    $scans = [Collections.Generic.List[object]]::new()
    $scan = $null
    $path = [Environment]::ExpandEnvironmentVariables($physicalPath)
    if (!$path -or ![IO.Path]::IsPathRooted($path) -or $path -match '^[/\\]{2}|%[^%]+%') {
        return 'MANUAL: 사이트 물리 경로를 로컬 절대경로로 확인할 수 없음'
    }
    try {
        $root = Invoke-CiipCommand { Get-Item -LiteralPath $path -ErrorAction Stop } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
        if ($root -isnot [IO.DirectoryInfo] -or
            ([int]$root.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
            return 'MANUAL: 사이트 물리 경로 또는 재분석 지점 확인 필요'
        }
        $pending = New-Object 'System.Collections.Generic.Stack[string]'
        # 판정 시간에 보고서 서식 처리 시간을 포함하지 않는다.
        if (Test-CiipTemporaryPath $root.FullName) { return 'MANUAL: 점검 임시 폴더 제외' }
        $pending.Push($root.FullName)
        $visited = 0
        while ($pending.Count) {
            $directory = $pending.Pop()
            $scan = @{Folder=$directory; Entries=[Collections.Generic.List[string]]::new(); Attributes=[Collections.Generic.List[object]]::new()}
            $scans.Add($scan)
            foreach ($child in [IO.Directory]::EnumerateFileSystemEntries($directory)) {
                if (Test-CiipTemporaryPath $child) { continue }
                $scan.Entries.Add($child)
                $visited++
                if ($visited -gt 5000) { return 'MANUAL: 하위 오류 설정 검색 범위 초과' }
                $attributes = [IO.File]::GetAttributes($child)
                $scan.Attributes.Add($attributes)
                if (([int]$attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                    return 'MANUAL: 하위 재분석 지점의 오류 응답 확인 필요'
                }
                if (([int]$attributes -band [int][IO.FileAttributes]::Directory) -ne 0) {
                    $pending.Push($child)
                } elseif ([IO.Path]::GetFileName($child).Equals('web.config', [StringComparison]::OrdinalIgnoreCase)) {
                    if ($directory -ne $root.FullName) { return 'MANUAL: 하위 web.config의 유효 오류 응답 확인 필요' }
                }
            }
        }
        return ''
    } catch {
        if ($null -ne $scan) { $scan.Error = $_ }
        return "MANUAL: 하위 오류 설정 검색 실패 ($($_.Exception.GetType().Name))"
    } finally {
        foreach ($scan in $scans) {
            $attributeFailure = $scan.Error -and $scan.Entries.Count -gt $scan.Attributes.Count
            $enumError = if (!$attributeFailure) { $scan.Error }
            Add-CiipCommandResult -Display "[IO.Directory]::EnumerateFileSystemEntries($(ConvertTo-CiipArgument $scan.Folder))" -Value $scan.Entries -Errors $enumError
            for ($i=0; $i -lt $scan.Attributes.Count; $i++) {
                Add-CiipCommandResult -Display "[IO.File]::GetAttributes($(ConvertTo-CiipArgument $scan.Entries[$i]))" -Value $scan.Attributes[$i]
            }
            if ($attributeFailure) {
                Add-CiipCommandResult -Display "[IO.File]::GetAttributes($(ConvertTo-CiipArgument $scan.Entries[-1]))" -Value $null -Errors $scan.Error
            }
        }
    }
}

$observations = New-Object 'System.Collections.Generic.List[string]'
function Add-Observation([string]$location, [string]$outcome) {
    $observations.Add("$outcome [$location]")
}
try {
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,PhysicalPath)
    if (!$sites.Count) { Add-Observation 'IIS' 'MANUAL: 사이트 없음' }
    foreach ($site in $sites) {
        $name = [string]$site.Name
        if (!$name) { Add-Observation 'IIS' 'MANUAL: 사이트 이름 누락'; continue }
        $childScope = Test-IisChildErrorScope ([string]$site.PhysicalPath)
        if ($childScope) { Add-Observation $name $childScope }
        try {
            if (@(Invoke-CiipCommand { Get-WebVirtualDirectory -Site $name -ErrorAction Stop } -Display "Get-WebVirtualDirectory -Site $(ConvertTo-CiipArgument $name) -ErrorAction Stop" -Fields Path).Count -gt 0) {
                Add-Observation $name 'MANUAL: 가상 디렉터리의 유효 오류 응답 확인 필요'
            }
        } catch { Add-Observation $name "MANUAL: 가상 디렉터리 조회 실패 ($($_.Exception.GetType().Name))" }
        $locations = @($name)
        $physical = @{ $name = [string]$site.PhysicalPath }
        try {
            foreach ($application in @(Invoke-CiipCommand { Get-WebApplication -Site $name -ErrorAction Stop } -Display "Get-WebApplication -Site $(ConvertTo-CiipArgument $name) -ErrorAction Stop" -Fields Path,PhysicalPath)) {
                if (!$application.Path) { Add-Observation $name 'MANUAL: 애플리케이션 경로 누락' }
                elseif ($application.Path -ne '/') {
                    $locations += "$name$($application.Path)"
                    $physical["$name$($application.Path)"] = [string]$application.PhysicalPath
                    # An application may live outside the site root; inspect its child web.config files too.
                    $childScope = Test-IisChildErrorScope ([string]$application.PhysicalPath)
                    if ($childScope) { Add-Observation "$name$($application.Path)" $childScope }
                }
            }
        } catch { Add-Observation $name "MANUAL: 애플리케이션 조회 실패 ($($_.Exception.GetType().Name))" }
        foreach ($location in $locations) {
            try {
                $section = Read-IisErrorSection -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $location
                # A web.config of the site or application overrides applicationHost.config.
                # An application without its own file still inherits from a parent application or the site root.
                $inherited = $false
                $scope = $location
                while ($scope) {
                    $parentFolder = [Environment]::ExpandEnvironmentVariables([string]$physical[$scope])
                    if ($parentFolder) {
                        $config = Join-Path $parentFolder 'web.config'
                        if (Invoke-CiipCommand { Test-Path -LiteralPath $config -ErrorAction SilentlyContinue } -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $config) -ErrorAction SilentlyContinue") { $inherited = $true }
                    }
                    $scope = if ($scope.Length -gt $name.Length) { $scope.Substring(0, $scope.LastIndexOf('/')) } else { '' }
                }
                if ($inherited) {
                    $appPath = "MACHINE/WEBROOT/APPHOST/$location"
                    $section = Read-IisErrorSection -PSPath $appPath
                }
                if (!$section) { Add-Observation $location 'MANUAL: httpErrors 설정 누락'; continue }
                $mode = [string]$section.errorMode
                if ($mode -in 'Detailed','2') {
                    Add-Observation $location "VULNERABLE: IIS 사용자 지정 오류 모드 미설정 ($mode). 실제 외부 정보 노출 여부는 별도 확인"
                    continue
                }
                # DetailedLocalOnly sends the custom pages to remote clients, so inspect them like Custom.
                if ($mode -notin 'Custom','1','DetailedLocalOnly','0' -or [string]$section.existingResponse -notin 'Replace','1') {
                    Add-Observation $location "MANUAL: 실제 오류 응답 교체 확인 필요 (errorMode=$mode, existingResponse=$($section.existingResponse))"
                    continue
                }
                Add-Observation "$location *" (Test-IisErrorFile $section.defaultResponseMode $section.defaultPath '')
                if ($null -eq $section.Collection) { Add-Observation $location 'MANUAL: 상태별 매핑 조회 불가'; continue }
                foreach ($mapping in $section.Collection) {
                    Add-Observation "$location $($mapping.statusCode).$($mapping.subStatusCode)" (Test-IisErrorFile $mapping.responseMode $mapping.path $mapping.prefixLanguageFilePath)
                }
            } catch { Add-Observation $location "MANUAL: httpErrors 조회 실패 ($($_.Exception.GetType().Name))" }
        }
    }
} catch { Add-Observation 'IIS' "MANUAL: 사이트 조회 실패 ($($_.Exception.GetType().Name))" }
finally { Stop-CiipWorkspace }
$finalResult = 'GOOD'
$status = '양호'
$summary = '조회한 사이트와 애플리케이션의 기본 및 상태별 오류 응답에 정적 안내 문구를 확인했습니다.'
if ($observations -match '^VULNERABLE:') {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = 'IIS 사용자 지정 오류 정책 위반 또는 오류 파일의 버전 정보 표기를 확인했습니다.'
} elseif (!$observations.Count -or $observations -match '^MANUAL:') {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '오류 응답의 설정 또는 본문을 확인할 수 없는 범위가 있습니다. 유효 httpErrors 설정과 외부 클라이언트에 반환된 오류 응답 본문을 대조하십시오.'
}
$commandOutput = ($observations | ForEach-Object {
    $text = $_ -replace '^(GOOD|MANUAL|VULNERABLE): ', ''
    $text = $text -replace '\(errorMode=([^,]+), existingResponse=', '(오류 모드: $1, 기존 응답 처리: '
    $text = $text -replace ' (\d{3})\.-1\]$', ' $1 하위 코드 전체]'
    "- 오류 응답: $text"
}) -join "`n"
$commandOutput += "`n- 표시 범위: 민감정보 보호를 위해 오류 파일 본문과 절대 주소의 경로·사용자 정보·쿼리 값 생략"

# 2. lib를 통한 결과 저장
$purpose = '에러 페이지에서 웹 서버 버전 및 종류, OS 정보 등 웹 서버와 관련된 불필요한 정보 및 에러 코드를 통한 기술적 취약점이 노출되는 것을 최소화하기 위함'
$threat = '에러 페이지에서 불필요한 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점 등을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함 필수 에러 코드에 대해 일원화된 에러 페이지로 관리하지 않는 경우 에러 코드를 통해 각종 정보 유추의 위험이 존재함'
$criteria_good = '웹 서비스 에러 페이지가 별도로 지정된 경우'
$criteria_bad = '웹 서비스 에러 페이지가 별도로 지정되지 않거나 에러 발생 시 중요 정보가 노출되는 경우'
$remediation = '필수 에러 코드에 대해 일원화된 에러 페이지 사용 및 에러 페이지 내 불필요 정보 노출 제한 설정'

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted '' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
