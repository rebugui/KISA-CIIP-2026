# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-20
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : SSL/TLS 활성화
# @Description : 웹 서비스에 SSL/TLS(HTTPS)를 활성화하여 통신 데이터를 암호화하고 중간자 공격(Man-in-the-Middle)을 방지합니다. SSL/TLS 미사용 시 평문 통화으로 인한 정보 탈취 및 도청 위험이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([string]$SiteName = $env:CIIP_IIS_TLS_SITE)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-20"
$ITEM_NAME = "SSL/TLS 활성화"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Get-IisBindingEvidence($Binding, $Label) {
    $endpoint = $Binding.EndPoint
    if ($null -ne $Label -and $endpoint) { $Label.Address = [string]$endpoint }
    Add-CiipCommandResult -Display '$Binding.EndPoint' -Value ([string]$endpoint)
    if (-not $endpoint -or $endpoint.Port -lt 1) { return 'UNKNOWN' }
    $address = $endpoint.Address
    if ($address.Equals([ipaddress]::Any)) { $address = [ipaddress]::Loopback }
    elseif ($address.Equals([ipaddress]::IPv6Any)) { $address = [ipaddress]::IPv6Loopback }
    elseif (-not [ipaddress]::IsLoopback($address)) {
        $isLocal = $false
        $addresses = [Collections.Generic.List[string]]::new()
        foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            foreach ($ip in $nic.GetIPProperties().UnicastAddresses) {
                $addresses.Add([string]$ip.Address)
                if ($ip.Address.Equals($address)) { $isLocal = $true }
            }
        }
        if (!$addresses.Count) { $addresses.Add('조회 0건') }
        Add-CiipCommandResult -Display 'foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) { $nic.GetIPProperties().UnicastAddresses.Address }' `
            -Value (@('(표시 속성: Address)') + $addresses.ToArray())
        if (-not $isLocal) { return 'UNKNOWN' }
    }
    $serverName = [string]$Binding.Host
    if ($null -ne $Label -and $serverName) { $Label.Address += " ($serverName)" }
    Add-CiipCommandResult -Display '$Binding.Host' -Value $serverName
    if (-not $serverName) { $serverName = $address.ToString() }
    if ([Uri]::CheckHostName($serverName) -eq 'Unknown') { return 'UNKNOWN' }
    if ($Binding.Protocol -eq 'http') {
        $uri = [UriBuilder]::new('http',$address.ToString(),$endpoint.Port).Uri
        $request = [Net.HttpWebRequest]::Create($uri)
        $request.Method = 'HEAD'
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.Timeout = [Threading.Timeout]::Infinite
        $request.ReadWriteTimeout = [Threading.Timeout]::Infinite
        $request.Host = [UriBuilder]::new('http',$serverName,$endpoint.Port).Uri.Authority
        $response = $null
        try {
            $display = "`$request.GetResponseAsync().GetAwaiter().GetResult() (HTTP HEAD $uri, Host: $($request.Host))"
            $pendingResponse = $request.GetResponseAsync()
            while (!$pendingResponse.IsCompleted) { Start-Sleep -Milliseconds 100 }
            $response = $pendingResponse.GetAwaiter().GetResult()
            Add-CiipCommandResult -Display $display -Value @('(표시 속성: StatusCode)', "StatusCode: $([int]$response.StatusCode)")
            if ([int]$response.StatusCode -ge 200 -and [int]$response.StatusCode -lt 300) { return 'PLAINTEXT' }
            if ([int]$response.StatusCode -in 301,302,303,307,308) {
                $destination = $null
                $https = [Uri]::TryCreate([string]$response.Headers['Location'],[UriKind]::Absolute,[ref]$destination) -and $destination.Scheme -eq 'https'
                Add-CiipCommandResult -Display '$response.Headers[''Location'']' -Value $(if ($response.Headers['Location']) { [string]$response.Headers['Location'] } else { '없음' })
                if ($https) { return 'REDIRECT' }
            }
        } catch {
            $cause = $_.Exception.GetBaseException()
            $failure = if ($cause -is [Net.WebException] -and $cause.Status -eq 'Timeout') { 'TimeoutException' } else { $cause.GetType().Name }
            Add-CiipCommandResult -Display $display -Value "(오류: $failure)"
            throw
        } finally { if ($response) { $response.Close() } else { $request.Abort() } }
        return 'UNKNOWN'
    }

    # Centralized certificate store bindings may not expose a local certificate hash.
    if ($Binding.Protocol -ne 'https') { return 'UNKNOWN' }
    $flags = $Binding.SslFlags
    Add-CiipCommandResult -Display '$Binding.SslFlags' -Value $flags
    if (([int]$flags -band 2) -ne 0) { return 'UNKNOWN' }
    $hash = $Binding.CertificateHash
    Add-CiipCommandResult -Display '$Binding.CertificateHash' -Value $hash
    $storeName = [string]$Binding.CertificateStoreName
    Add-CiipCommandResult -Display '$Binding.CertificateStoreName' -Value $storeName
    if (-not $hash -or -not $storeName) { return 'UNKNOWN' }
    $pin = [BitConverter]::ToString($hash).Replace('-','')
    $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName,'LocalMachine')
    try {
        $display = "[Security.Cryptography.X509Certificates.X509Store]::new($(ConvertTo-CiipArgument $storeName),'LocalMachine').Open('ReadOnly, OpenExistingOnly')"
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly, OpenExistingOnly')
        Add-CiipCommandResult -Display $display -Value '(출력 없음)'
        $display = "`$store.Certificates.Find('FindByThumbprint',$(ConvertTo-CiipArgument $pin),`$false)"
        $certs = $store.Certificates.Find('FindByThumbprint',$pin,$false)
        if ($certs.Count) {
            Add-CiipCommandResult -Display $display -Value $certs -Fields Thumbprint,HasPrivateKey
        } else { Add-CiipCommandResult -Display $display -Value '조회 0건' }
        if ($certs.Count -ne 1 -or -not $certs[0].HasPrivateKey) { return 'UNKNOWN' }
    } catch {
        Add-CiipCommandResult -Display $display -Value $null -Errors $_
        throw
    } finally { $store.Close() }

    Get-IisTlsPeerEvidence $address $endpoint.Port $serverName $pin
}

function Get-IisTlsPeerEvidence([ipaddress]$Address,[int]$Port,[string]$ServerName,[string]$Pin) {
    $client = [Net.Sockets.TcpClient]::new($Address.AddressFamily)
    $ssl = $null
    $peer = @{Errors=-1; Fingerprint=$null}
    # Bind the verifier to this socket and only accept the certificate selected by IIS.
    $verify = {
        param($sender,$certificate,$chain,$policyErrors)
        $peer.Errors = [int]$policyErrors
        if ($null -ne $certificate) { $peer.Fingerprint = $certificate.GetCertHashString() }
        return ($null -ne $certificate -and $peer.Fingerprint -eq $Pin)
    }.GetNewClosure()
    try {
        $display = "`$client.ConnectAsync($(ConvertTo-CiipArgument $Address.ToString()),$Port).GetAwaiter().GetResult()"
        $pendingConnection = $client.ConnectAsync($Address,$Port)
        while (!$pendingConnection.IsCompleted) { Start-Sleep -Milliseconds 100 }
        $null = $pendingConnection.GetAwaiter().GetResult()
        Add-CiipCommandResult -Display $display -Value '연결 성공'
        $display = "`$ssl.AuthenticateAsClient($(ConvertTo-CiipArgument $ServerName),`$null,[Security.Authentication.SslProtocols]::None,`$false) (TLS ${Address}:$Port SNI=$ServerName)"
        $ssl = [Net.Security.SslStream]::new($client.GetStream(),$false,$verify)
        $ssl.AuthenticateAsClient($ServerName,$null,[Security.Authentication.SslProtocols]::None,$false)
        Add-CiipCommandResult -Display $display -Value @(
            '(표시 속성: IsAuthenticated, IsEncrypted, PolicyErrors, Thumbprint)'
            "IsAuthenticated: $($ssl.IsAuthenticated)"
            "IsEncrypted: $($ssl.IsEncrypted)"
            "PolicyErrors: $($peer.Errors)"
            "Thumbprint: $($peer.Fingerprint)"
        )
        if ($ssl.IsAuthenticated -and $ssl.IsEncrypted -and $peer.Errors -ge 0 -and
            $ssl.RemoteCertificate.GetCertHashString() -eq $Pin) {
            if ($peer.Errors -eq 0) { return 'VERIFIED' }
            return 'TLS_CERT_REVIEW'
        }
    } catch {
        $cause = $_.Exception.GetBaseException()
        $failure = if ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq 'TimedOut') { 'TimeoutException' } else { $cause.GetType().Name }
        $details = @("(오류: $failure)")
        if ($peer.Errors -ge 0) { $details += "PolicyErrors: $($peer.Errors)" }
        if ($peer.Fingerprint) { $details += "Thumbprint: $($peer.Fingerprint)" }
        Add-CiipCommandResult -Display $display -Value $details
        throw
    } finally {
        if ($ssl) { $ssl.Dispose() }
        $client.Close()
    }
    return 'UNKNOWN'
}

# 사이트의 모든 앱·가상 디렉터리·하위 설정에서 HTTPS 전환이 유효할 때만 $true를 반환한다.
function Test-IisHttpsRedirect($Site) {
    $name = [string]$Site.Name
    $urls = [Collections.Generic.List[string]]::new()
    foreach ($app in $Site.Applications) {
        foreach ($directory in $app.VirtualDirectories) {
            $base = ([string]$app.Path).TrimEnd('/') + $directory.Path
            $urls.Add($base)
            $path = [Environment]::ExpandEnvironmentVariables([string]$directory.PhysicalPath).TrimEnd('\', '/')
            if (![IO.Path]::IsPathRooted($path) -or $path -match '^[/\\]{2}|%[^%]+%') { return $false }
            # 하위 web.config가 전환을 끄거나 바꿀 수 있다.
            $files = [IO.Directory]::GetFiles($path,'web.config','AllDirectories')
            Add-CiipCommandResult -Display "[IO.Directory]::GetFiles($(ConvertTo-CiipArgument $path),'web.config','AllDirectories')" -Value $(if ($files.Count) { $files } else { '조회 0건' })
            foreach ($file in $files) {
                $child = [IO.Path]::GetDirectoryName($file).Substring($path.Length).Replace('\','/')
                if ($child) { $urls.Add($base.TrimEnd('/') + $child) }
            }
        }
    }
    if (!$urls.Count) { return $false }
    # location 태그로 하위 경로만 따로 설정한 경우도 포함한다.
    $locations = @(foreach ($location in $manager.GetApplicationHostConfiguration().GetLocationPaths()) {
        if ($location -like "$([WildcardPattern]::Escape($name))/*") { $location.Substring($name.Length) }
    })
    foreach ($url in $urls) {
        foreach ($location in $manager.GetWebConfiguration($name,$url).GetLocationPaths()) {
            if ($location) { $locations += $url.TrimEnd('/') + '/' + $location }
        }
    }
    foreach ($url in @($urls) + $locations) {
        $section = $manager.GetWebConfiguration($name,$url).GetSection('system.webServer/httpRedirect')
        $enabled = $section.GetAttributeValue('enabled')
        $childOnly = $section.GetAttributeValue('childOnly')
        $https = [string]$section.GetAttributeValue('destination') -match '^https://[^/]'
        # wildcard 항목은 일부 경로를 다른 주소로 보낼 수 있다.
        $entries = @($section.GetCollection()).Count
        Add-CiipCommandResult -Display "`$manager.GetWebConfiguration($(ConvertTo-CiipArgument $name),$(ConvertTo-CiipArgument $url)).GetSection('system.webServer/httpRedirect')" `
            -Value @('(표시 속성: enabled, childOnly, destination, 경로별 항목 수)', "enabled: $enabled", "childOnly: $childOnly", "destination: $(if ($https) { 'https 주소' } else { 'https 주소 아님' })", "경로별 항목: ${entries}개")
        if ($enabled -isnot [bool] -or !$enabled -or $childOnly -isnot [bool] -or $childOnly -or !$https -or $entries) { return $false }
    }
    return $true
}

function Measure-IisTransport($Sites,[string]$SiteName) {
    $result = [ordered]@{Details=[Collections.Generic.List[string]]::new(); Sites=0; Verified=0; CertReview=0; Plain=0; Unknown=0; Result='MANUAL'}
    try {
        foreach ($site in $Sites) {
            try {
                $name = [string]$site.Name
                if (-not $name) { throw '사이트 이름 조회 실패' }
                if ($SiteName -and $name -ne $SiteName) { continue }
                $result.Sites++
                $siteState = [string]$site.State
                Add-CiipCommandResult -Display '$site.State' -Value $siteState
                $result.Details.Add("- [$name] 사이트 상태: $(if ($siteState) { $siteState } else { '확인 불가' })")
                if ($siteState -eq 'Stopped') {
                    # 중지된 사이트는 요청을 받지 않으므로 이름과 바인딩만 남긴다.
                    $stopped = @(foreach ($binding in $site.Bindings) { "$($binding.Protocol) $($binding.BindingInformation)".Trim() }) -join ', '
                    $result.Details.Add("- [$name] 중지되어 판정에서 제외한 바인딩: $(if ($stopped) { $stopped } else { '0개' })")
                    continue
                }
                if ($siteState -ne 'Started') { throw '사이트 실행 상태 확인 필요' }
                $tls = @()
                $http = @()
                $complete = $true
                foreach ($binding in $site.Bindings) {
                    switch ([string]$binding.Protocol) {
                        'https' { $tls += $binding }
                        'http' { $http += $binding }
                        '' { $complete = $false }
                    }
                }
                if (-not $complete) { $result.Unknown++ }
                if ($tls.Count) {
                    foreach ($binding in $tls) {
                        $label = @{Address='주소 확인 불가'}
                        $detail = '확인 불가'
                        try {
                            switch (Get-IisBindingEvidence $binding $label) {
                                'VERIFIED' { $result.Verified++; $detail = '등록 인증서와 TLS 일치' }
                                'TLS_CERT_REVIEW' { $result.Verified++; $result.CertReview++; $detail = 'TLS 일치, 인증서 이름·신뢰 정책 확인 필요' }
                                default { $result.Unknown++ }
                            }
                        } catch { $result.Unknown++ }
                        $result.Details.Add("- [$name] HTTPS $($label.Address): $detail")
                    }
                } elseif ($complete -and $http.Count) {
                    $plain = $false
                    $redirects = 0
                    foreach ($binding in $http) {
                        $label = @{Address='주소 확인 불가'}
                        $detail = '정상 응답 확인 불가'
                        try {
                            switch (Get-IisBindingEvidence $binding $label) {
                                'PLAINTEXT' { $plain = $true; $detail = 'HTTPS 없이 HTTP 정상 응답' }
                                'REDIRECT' { $redirects++; $detail = "'/' 요청을 HTTPS로 전환" }
                            }
                        } catch { $result.Unknown++ }
                        $result.Details.Add("- [$name] HTTP $($label.Address): $detail")
                    }
                    if ($plain) { $result.Plain++ }
                    elseif ($redirects -ne $http.Count) { $result.Unknown++ }
                    else {
                        $whole = $false
                        try { $whole = Test-IisHttpsRedirect $site } catch { $whole = $false }
                        if ($whole) { $result.Details.Add("- [$name] 전체 경로 HTTPS 전환: 확인 (HTTPS 전환 전용 사이트, 판정에서 제외)") }
                        else { $result.Unknown++; $result.Details.Add("- [$name] 전체 경로 HTTPS 전환: 확인 필요 ('/' 이외 경로의 전환 설정 미확인)") }
                    }
                } else { $result.Unknown++ }
            } catch { $result.Unknown++ }
        }
    } catch { $result.Unknown++ }
    if ($result.Plain) { $result.Result = 'VULNERABLE' }
    elseif ($result.Sites -gt 0 -and $result.Verified -gt 0 -and $result.Unknown -eq 0) { $result.Result = 'GOOD' }
    return $result
}

$script:CiipReportTarget = if ($SiteName) { 'iis:site:' + $SiteName.ToLowerInvariant() } else { 'iis:server' }
$manager = $null
try {
    $assembly = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
    Invoke-CiipCommand { Add-Type -Path $assembly -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly) -ErrorAction Stop"
    try {
        $manager = New-Object Microsoft.Web.Administration.ServerManager
    } catch {
        Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_
        throw
    }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    $sites = Read-CiipIisSites $manager
    $check = Measure-IisTransport $sites $SiteName
} catch {
    $check = @{Failure=$_.Exception.GetType().Name; Sites=0; Verified=0; CertReview=0; Plain=0; Unknown=1; Result='MANUAL'}
} finally {
    if ($manager) { $manager.Dispose() }
    Stop-CiipWorkspace
}
$commandExecuted = '실행 없음: IIS 바인딩 조회 전 중단'
$finalResult = $check.Result
$status = @{GOOD='양호'; VULNERABLE='취약'; MANUAL='수동진단'}[$finalResult]
$summary = switch ($finalResult) {
    'GOOD' { '각 IIS HTTPS 바인딩에서 등록된 인증서와 일치하는 암호화 연결을 확인했습니다.' }
    'VULNERABLE' { '로컬 IIS에서 HTTPS 바인딩 없이 평문 HTTP 요청을 정상 처리하는 사이트가 있습니다. 앞단에서 TLS를 종료하면 해당 종단의 설정도 확인하세요.' }
    default { '사이트 실행 상태와 바인딩, 인증서 이름·신뢰·개인 키 연결 및 실제 TLS 종단을 확인하세요.' }
}
$scope = if ($SiteName) { $SiteName } else { '전체 서버' }
$commandOutput = @(
    "- 범위: $scope"
    if (!$check.Sites -and $check.Unknown) { '- 사이트: 확인 불가 (사이트 목록 또는 이름 조회 실패)' }
    else { "- 사이트: $($check.Sites)개" }
    if ($check.Failure) { "- IIS 구성: 확인 불가 ($($check.Failure))" }
    if ($check.Unknown -and !$check.Verified) { '- 등록 인증서와 TLS 일치: 확인 불가 (바인딩 또는 연결 확인 미완료)' }
    else { "- 등록 인증서와 TLS 일치: $($check.Verified)건" }
    if ($check.Unknown -and !$check.CertReview) { '- 인증서 이름·신뢰 정책 별도 확인: 확인 불가 (TLS 확인 미완료)' }
    else { "- 인증서 이름·신뢰 정책 별도 확인: $($check.CertReview)건" }
    if ($check.Unknown -and !$check.Plain) { '- HTTPS 없이 HTTP 정상 응답: 확인 불가 (바인딩 또는 응답 확인 미완료)' }
    else { "- HTTPS 없이 HTTP 정상 응답: $($check.Plain)개 사이트" }
    "- 추가 확인: $($check.Unknown)건"
    $check.Details
) -join "`n"

# 2. lib를 통한 결과 저장
$purpose = '서버와 클라이언트 간 통신 시 데이터의 평문 전송을 사용하지 않고 데이터가 암호화되는 SSL/TLS 인증 암호화 접속을 통해 스니핑을 통한 정보 유출의 위험을 방지하기 위함'
$threat = '웹상의 데이터 통신 시 서버와 클라이언트 간에 데이터를 평문 전송하는 경우, 간단한 도청(스니핑)을 통해 정보가 탈취 및 도용될 위험이 존재함 SSL/TLS가 활성화되어 있지 않을 경우, 데이터는 암호화되지 않아 공격자가 중간에서 데이터를 가로채거나 도청할 수 있으며, 더 나아가 평문으로 전송되어 중간에서 변경될 우려가 있어 데이터의 정확성이 훼손될 위험이 존재함'
$criteria_good = 'SSL/TLS 설정이 활성화되어 있는 경우'
$criteria_bad = 'SSL/TLS 설정이 비활성화되어 있는 경우'
$remediation = '웹 서비스 내 SSL/TLS 활성화 설정'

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
