# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-16
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 헤더 정보 노출 제한
# @Description : HTTP 응답 헤더에서 Server, X-Powered-By 등 서버 정보를 제거하거나 제한하여 정보 유출을 방지합니다. 서버 버전 정보 노출 시 공격자가 해당 버전의 취약점을 악용한 공격이 가능해집니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([string[]]$HeaderPath)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-16"
$ITEM_NAME = "웹 서비스 헤더 정보 노출 제한"
$SEVERITY = "중"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

if (-not $HeaderPath -and $env:CIIP_IIS_RESPONSE_HEADERS) {
    $configuredPaths = $env:CIIP_IIS_RESPONSE_HEADERS
    if ($configuredPaths.TrimStart().StartsWith("[")) {
        try {
            # PowerShell 5.1은 배열을 객체 하나로 내보내므로 변수에 받은 뒤 감싼다.
            $decoded = ConvertFrom-Json -InputObject $configuredPaths -ErrorAction Stop
            $paths = @($decoded)
            if ($paths.Count -gt 0 -and @($paths | Where-Object {
                $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_)
            }).Count -eq 0) {
                $HeaderPath = $paths
            }
        } catch {
            $HeaderPath = @()
        }
    } else {
        $HeaderPath = @($configuredPaths)
    }
}
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS 바인딩별 정상 응답과 오류 응답의 헤더 증적을 확인하세요."
$commandExecuted = '실행 없음: 제출된 응답 헤더 증적 없음'
$fileFacts = [Collections.Generic.List[string]]::new()
if ($configuredPaths -and !$HeaderPath) { $fileFacts.Add("- 증적 파일 목록: 형식 확인 불가 (입력값 $configuredPaths)") }

$checked = 0
$responseFiles = 0
$exposed = 0
$incomplete = 0
foreach ($path in $HeaderPath) {
    $hasResponse = $false
    $readCommand = $null
    $readError = $null
    $visible = [Collections.Generic.List[string]]::new()
    try {
        $file = Invoke-CiipCommand { Get-Item -LiteralPath $path -ErrorAction Stop } `
            -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
        if ($file -isnot [System.IO.FileInfo] -or
            ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -or
            $file.Length -gt 8MB) { throw '지원하지 않는 증적 파일' }
        $encoding = [System.Text.UTF8Encoding]::new($false, $true)
        $readCommand = "[System.IO.File]::ReadAllBytes($(ConvertTo-CiipArgument $file.FullName))"
        $text = $encoding.GetString([System.IO.File]::ReadAllBytes($file.FullName)).TrimStart([char]0xfeff)
        $text = $text.Replace("`r`n", "`n")
        if ($text.EndsWith("`n`n")) { $text = $text.TrimEnd([char]10) + "`n`n" }
        $blocks = [regex]::Split($text, "`n`n")
        $complete = $blocks[-1] -eq ''
        if (!$complete) { $fileFacts.Add("- $path 마지막 응답: 헤더 종료 구분 없음") }
        $normal = $false
        $errorResponse = $false
        for ($index = 0; $index -lt $blocks.Length - 1; $index++) {
            $lines = $blocks[$index].Split([char]10)
            if ($blocks[$index].Contains("`r") -or $lines[0] -cnotmatch '^HTTP/(?:1\.[01]|[23](?:\.0)?) ([1-5])[0-9]{2}(?: .*)?$') {
                $complete = $false
                $visible.Add("(응답 $($index + 1): HTTP 형식 오류)")
                foreach ($line in $lines) { $visible.Add($line) }
                continue
            }
            $class = $Matches[1]
            $valid = $true
            $count = 0
            $unknown = $false
            foreach ($line in ($lines | Select-Object -Skip 1)) {
                if ($line -notmatch '^([!#$%&''*+.^_`|~0-9A-Za-z-]+):(.*)$') { $valid = $false; break }
                $name = $Matches[1]
                $value = $Matches[2].Trim()
                if (-not $value -or $name -notin @('server','x-powered-by','x-aspnet-version','x-aspnetmvc-version','x-runtime-version')) { continue }
                if ($name -like '*-version' -or $value -match '/v?\d|\b\d+(?:\.\d+)+\b|\b(linux|windows|ubuntu|debian|centos|rhel|sunos|solaris|freebsd|aix|libc|x86_64|aarch64)\b') {
                    $count++
                } elseif ($name -eq 'x-powered-by') {
                    if ($value -match '\b(jeus|webtob|servlet|jsp|java|php|asp\.net)\b') { $count++ } else { $unknown = $true }
                }
            }
            if (-not $valid) {
                $complete = $false
                $visible.Add("(응답 $($index + 1): 헤더 형식 오류)")
                foreach ($line in $lines) { $visible.Add($line) }
                continue
            }
            foreach ($line in $lines) { $visible.Add($line) }
            foreach ($header in 'Server','X-Powered-By','X-AspNet-Version','X-AspNetMvc-Version','X-Runtime-Version') {
                $matching = @($lines | Where-Object { $_ -match "^${header}:" })
                if (!$matching.Count) { $visible.Add("${header}: 없음") }
            }
            if ($lines[0] -match '^HTTP/1\.[01] 200 Connection established[ \t]*$') { continue }
            if (!$hasResponse) { $responseFiles++; $hasResponse = $true }
            $fileFacts.Add("- $path 응답 $($index + 1) 서버 정보 노출: ${count}건")
            $exposed += $count
            if ($unknown) { $complete = $false }
            if ($class -eq '2') { $normal = $true }
            if ($class -in @('4','5')) { $errorResponse = $true }
        }
        if ($blocks[-1] -ne '') {
            $visible.Add('(마지막 응답: 헤더 종료 구분 없음)')
            foreach ($line in $blocks[-1].Split([char]10)) { $visible.Add($line) }
        }
        $checked++
        if (-not ($complete -and $normal -and $errorResponse)) { $incomplete++ }
    } catch {
        $incomplete++
        $readError = $_
        $fileFacts.Add("- $path 증적 조회: 확인 불가 ($($_.Exception.GetType().Name))")
    } finally {
        if ($readCommand) {
            if (!$visible.Count) { $visible.Add('(파일 읽기 또는 헤더 형식 확인 불가)') }
            Add-CiipCommandResult -Display $readCommand -Value $visible -Errors $readError
        }
    }
}
$commandOutput = @(
    if (!$HeaderPath -and !$configuredPaths) {
        '- 서버 정보 노출: 확인 불가 (헤더 자료 미제출)'
    } elseif (!$HeaderPath) {
        '- 서버 정보 노출: 확인 불가 (증적 파일 목록 형식 오류)'
    } else {
        "- 확인한 증적: ${responseFiles}개 / 제출 $($HeaderPath.Count)개"
        if (!$responseFiles -and !$checked) { '- 서버 정보 노출: 확인 불가 (읽은 증적 없음)' }
        elseif (!$responseFiles) { '- 서버 정보 노출: 확인 불가 (해석할 수 있는 응답 없음)' }
        elseif ($incomplete) { "- 서버 정보 노출: ${exposed}건 (확인한 범위)" }
        else { "- 서버 정보 노출: ${exposed}건" }
        "- 확인 필요: ${incomplete}개"
    }
    $fileFacts
) -join "`n"
$sites = $null
$needsReview = $true
if (!$exposed -and $checked -gt 0 -and !$incomplete) {
    try {
        $webSites = 0
        $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,Bindings -Nested @{Bindings=@{Collection=@{protocol=$null}}})
        foreach ($site in $sites) {
            $bindings = $site.Bindings.Collection
            if ($null -eq $bindings) { throw '바인딩 목록 조회 실패' }
            $isWeb = $false
            foreach ($binding in $bindings) {
                $protocol = [string]$binding.protocol
                if ([string]::IsNullOrWhiteSpace($protocol)) { throw '프로토콜 조회 실패' }
                if ($protocol -in 'http','https') { $isWeb = $true }
            }
            if ($isWeb) {
                $webSites++
                $commandOutput += "`n- HTTP(S) 사이트 이름: $(if ($site.Name) { $site.Name } else { '확인 불가' })"
            }
        }
        $commandOutput += "`n- HTTP(S) 사이트: ${webSites}개"
        $needsReview = $webSites -gt 1
    } catch {
        $commandOutput += "`n- HTTP(S) 사이트: 확인 불가 (사이트 또는 바인딩 조회 실패, $($_.Exception.GetType().Name))"
    }
} else {
    try {
        $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name)
    } catch {
        $commandOutput += "`n- IIS 사이트: 확인 불가 (목록 조회 실패)"
    }
}
# 오류 페이지 설정은 참고용이며 헤더 판정에는 사용하지 않는다.
foreach ($site in $sites) {
    $name = [string]$site.Name
    if (!$name) {
        $commandOutput += "`n- 오류 페이지 설정: 확인 불가 (사이트 이름 누락)"
        continue
    }
    try {
        $mode = Invoke-CiipCommand { Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $name -Filter 'system.webServer/httpErrors' -Name errorMode -ErrorAction Stop } `
            -Display "Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(ConvertTo-CiipArgument $name) -Filter 'system.webServer/httpErrors' -Name errorMode -ErrorAction Stop" -Fields Value
        # 열거형 설정은 Value 속성이 없는 문자열로 나올 수 있다.
        $modeValue = if ($mode -is [string]) { $mode } else { [string]$mode.Value }
        $modeText = if ([string]::IsNullOrWhiteSpace($modeValue)) { '확인 불가' }
            elseif ($modeValue -in 'Custom','1') { '사용자 지정' }
            else { $modeValue }
    } catch { $modeText = '확인 불가 (조회 실패)' }
    $commandOutput += "`n- [$name] 오류 페이지 설정 (applicationHost.config 기준, 참고): $modeText"
}
if ($exposed -gt 0) {
    $finalResult = "VULNERABLE"
    $status = "취약"
    $summary = "응답 헤더에 서버 버전, 운영체제 또는 실행 환경 식별 정보가 노출됩니다."
} elseif ($checked -gt 0 -and $incomplete -eq 0 -and $needsReview) {
    $summary = "HTTP(S) 사이트가 여러 개이거나 사이트 또는 바인딩을 확인할 수 없습니다. 사이트별 응답 헤더를 확인하세요."
} elseif ($checked -gt 0 -and $incomplete -eq 0) {
    $finalResult = "GOOD"
    $status = "양호"
    $summary = "제공된 정상 및 오류 응답 헤더에서 버전이나 운영체제 정보가 보이지 않습니다."
}

# 가이드라인 변수
$purpose = 'HTTP 응답 헤더에서 웹 서버 버전 및 종류,OS 정보 등 웹 서버와 관련된 정보가 불필요하게 노출되는 것을 최소화하기 위함'
$threat = '웹 서버 및 OS 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함'
$criteria_good = 'HTTP 응답 헤더에서 웹 서버 정보가 노출되지 않는 경우'
$criteria_bad = 'HTTP 응답 헤더에서 웹 서버 정보가 노출되는 경우'
$remediation = '응답 헤더에 표시되는 정보를 최소한으로 제한하여 설정'

# 결과 저장
try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $sites $null
} catch { $commandOutput += "`n- 참고 IIS 정보: 확인 불가" }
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
