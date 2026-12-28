# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-33
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 하
# @Title       : HTTP/FTP/SMTP 배너차단
# @Description : HTTP/FTP/SMTP 서비스 배너 정보 노출 차단으로 불필요한 정보 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-33"
$ITEM_NAME = "HTTP/FTP/SMTP 배너차단"
$SEVERITY = "하"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
    Write-Host ""
}

# One local response can establish exposure. It cannot establish coverage of other bindings.
function Get-W33BannerObservation([string]$Protocol, [string]$Path, $ListenerPorts) {
    if ($Path -match '^[/\\]{2}') { throw '로컬 증적 파일 필요' }
    $script:commandExecuted += "; Get-Item -LiteralPath '$Path'"
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        $file.Length -gt 128KB) { throw '증적 파일 형식 확인 필요' }
    $script:commandExecuted += "; [IO.File]::ReadAllText('$($file.FullName)')"
    $capture = [IO.File]::ReadAllText($file.FullName, [Text.UTF8Encoding]::new($false,$true)) | ConvertFrom-Json -ErrorAction Stop
    if (!$env:COMPUTERNAME -or $capture.computer_name -isnot [string] -or
        $capture.computer_name -ne $env:COMPUTERNAME -or $capture.protocol -isnot [string] -or
        $capture.protocol -ne $Protocol -or ($capture.port -isnot [int] -and $capture.port -isnot [long]) -or
        $capture.port -lt 1 -or $capture.port -gt 65535 -or $capture.port -notin $ListenerPorts -or
        $capture.response -isnot [string]) { throw '현재 호스트·프로토콜·수신 포트 대조 필요' }
    $response = $capture.response.Replace("`r`n", "`n")
    $httpProduct = '(?i)\b(?:Microsoft(?:-IIS| HTTPAPI)|Apache|nginx|ASP\.NET|PHP)\b|\b[a-z][a-z0-9._-]*/v?\d+(?:\.\d+)*\b'
    $exposed = @()
    if ($Protocol -eq 'HTTP') {
        $end = $response.IndexOf("`n`n")
        if ($end -lt 0) { throw 'HTTP 헤더 끝 확인 필요' }
        $lines = $response.Substring(0, $end).Split([char]10)
        if ($lines[0] -notmatch '^HTTP/(1\.[01]|2(\.0)?|3(\.0)?) [2-5]\d\d( [^\r\n]*)?$' -or
            $lines[0] -match '^HTTP/1\.[01] 200 Connection established\s*$') { throw 'HTTP 응답 시작 행 확인 필요' }
        foreach ($line in $lines | Select-Object -Skip 1) {
            if ($line -notmatch '^([!#$%&''*+.^_`|~A-Za-z0-9-]+):[ \t]*([^\x00-\x08\x0A-\x1F\x7F]*)$') { throw 'HTTP 헤더 형식 확인 필요' }
            $name = $Matches[1]
            $value = $Matches[2]
            if ($name -in 'Server','X-Powered-By' -and $value -match $httpProduct) { $exposed += $name }
        }
    } else {
        $lines = $response.TrimEnd([char]10).Split([char]10)
        if ($lines.Count -ne 1 -or $lines[0] -notmatch '^220 ([^\x00-\x1F\x7F]+)$') { throw '완전한 220 접속 인사 확인 필요' }
        $greeting = $Matches[1]
        $product = if ($Protocol -eq 'FTP') { '\b(Microsoft FTP|vsftpd|ProFTPD|FileZilla|Pure-FTPd)\b' }
                   else { '\b(Microsoft (?:ESMTP|SMTP)|OpenSMTPD|Postfix|Exim|Sendmail)\b' }
        if ($greeting -match $product) { $exposed += '220' }
    }
    if ($exposed.Count) { return "포트 $($capture.port) 응답에서 제품 배너 확인 ($($exposed -join ', '))" }
}

$roles = [ordered]@{HTTP='Web-Server'; FTP='Web-Ftp-Server'; SMTP='SMTP-Server'}
$details = @()
$absent = 0
$exposed = $false
$submitted = $false
$ports = @()
$inventoryAvailable = $false
$commandExecuted = 'Get-NetTCPConnection -State Listen'
try {
    $listeners = @(Get-NetTCPConnection -State Listen -ErrorAction Stop)
    foreach ($listener in $listeners) {
        if ($null -eq $listener.LocalPort -or [int]$listener.LocalPort -lt 1 -or [int]$listener.LocalPort -gt 65535) { throw '수신 포트 식별 실패' }
        $ports += [int]$listener.LocalPort
    }
    $inventoryAvailable = $true
} catch { $details += '로컬 TCP 수신 포트 조회 실패' }
foreach ($protocol in $roles.Keys) {
    $state = '조회 불가'
    try {
        $commandExecuted += "; Get-WindowsFeature -Name '$($roles[$protocol])'"
        $role = Get-WindowsFeature -Name $roles[$protocol] -ErrorAction Stop
        if ($role.Name -eq $roles[$protocol] -and $role.InstallState -in 'Installed','Available','Removed') { $state = [string]$role.InstallState }
    } catch { }
    $details += "$protocol 역할 $($roles[$protocol])=$state"
    if ($state -in 'Available','Removed') { $absent++ }
    if ($state -eq 'Installed') {
        try {
            switch ($protocol) {
                'HTTP' {
                    $commandExecuted += '; Get-WebConfigurationProperty -PSPath ''MACHINE/WEBROOT/APPHOST'' -Filter ''system.webServer/httpProtocol'' -Name ''customHeaders'''
                    $headers = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/httpProtocol' -Name 'customHeaders' -ErrorAction Stop
                    if ($null -eq $headers.Collection) { throw '헤더 조회 불완전' }
                    $names = @($headers.Collection | Where-Object { $_.Name -in 'Server','X-Powered-By' -and ![string]::IsNullOrWhiteSpace($_.Value) } | ForEach-Object Name)
                    $details += "HTTP 서버 기본 사용자 지정 배너 헤더 $($names.Count)개 ($($names -join ', ')). 사이트별 실응답 확인 필요."
                }
                'FTP' {
                    $commandExecuted += '; Get-WebConfigurationProperty -PSPath ''MACHINE/WEBROOT/APPHOST'' -Filter ''system.applicationHost/sites/siteDefaults/ftpServer/messages'' -Name ''suppressDefaultBanner'''
                    $flag = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/sites/siteDefaults/ftpServer/messages' -Name 'suppressDefaultBanner' -ErrorAction Stop
                    if ($flag.Value -isnot [bool]) { throw '기본값 조회 불완전' }
                    $details += "FTP 서버 기본 suppressDefaultBanner=$($flag.Value). 사이트별 메시지와 접속 인사 확인 필요."
                }
                'SMTP' {
                    $commandExecuted += '; Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsSmtpServerSetting -Property ConnectResponse'
                    $servers = @(Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsSmtpServerSetting -Property ConnectResponse -ErrorAction Stop)
                    $configured = @($servers | Where-Object {![string]::IsNullOrWhiteSpace($_.ConnectResponse)})
                    $details += "SMTP 가상 서버 $($servers.Count)개, ConnectResponse 설정 $($configured.Count)개. 서버별 접속 인사 확인 필요."
                }
            }
        } catch { $details += "$protocol 로컬 배너 설정 조회 불완전. 실제 응답 확인 필요." }
    }
    $path = [Environment]::GetEnvironmentVariable("CIIP_W33_${protocol}_BANNER")
    if ($path) {
        $submitted = $true
        try {
            $observation = Get-W33BannerObservation $protocol $path $ports
            if ($observation) { $details += "$protocol $observation"; $exposed = $true }
            else { $details += "$protocol 제출된 응답에서 제품 배너 미확인. 다른 바인딩 대조 필요." }
        } catch { $details += "$protocol 응답 증적의 형식·대상 또는 수신 포트 대조 불가." }
    }
}
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'HTTP 정상·오류 응답의 Server/X-Powered-By와 FTP·SMTP 접속 인사를 바인딩별로 확인하세요. 응답 증적 경로 CIIP_W33_HTTP_BANNER, CIIP_W33_FTP_BANNER, CIIP_W33_SMTP_BANNER에 UTF-8 JSON(computer_name, protocol, port, response)을 제공할 수 있습니다.'
if ($exposed) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '현재 대상의 수신 포트와 일치하는 접속 응답에서 제품 배너가 확인되었습니다.'
} elseif ($absent -eq 3 -and $inventoryAvailable -and $ports.Count -eq 0 -and !$submitted) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '세 Windows 역할이 설치되지 않았고 로컬 TCP 수신 포트가 없습니다.'
}
if ($inventoryAvailable) { $details += "로컬 TCP 수신 포트 항목 $($ports.Count)개. 사용자 지정 포트를 포함해 역할 외 서비스도 확인하세요." }
$commandOutput = $details -join "`n"

# Define guideline variables
$purpose = "HTTP/FTP/SMTP 서비스 접속 배너를 통한 불필요한 정보 노출을 방지하기 위함"
$threat = "서비스 접속 배너가 차단되지 않는 경우 임의의 사용자가 HTTP, FTP, SMTP 접속 시도 시 노출되는 접속 배너 정보를 수집하여 악의적인 공격에 이용할 위험이 존재함"
$criteria_good = "HTTP,FTP,SMTP 접속 시 배너 정보가 보이지 않는 경우"
$criteria_bad = "HTTP,FTP,SMTP 접속 시 배너 정보가 보이는 경우"
$remediation = "사용하지 않는 경우 IIS 서비스 중지/ 사용 안 함, 사용 시 속성 값 수정"

# Save results using lib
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
