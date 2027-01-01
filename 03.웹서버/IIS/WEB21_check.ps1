# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-21
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : HTTP 리디렉션
# @Description : 선택한 루프백 HTTP 경로의 응답과 HTTPS 리디렉션 목적지를 확인합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-21"
$ITEM_NAME = "HTTP 리디렉션"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

# IIS 바인딩 하나에 GET /를 보내고 현황 문구와 평문 정상 응답 여부를 반환한다.
function Get-IisHttpBindingResponse([string]$Information) {
    $answer = @{ Received = $false; Success = $false; Plain = $false; Text = '요청하지 않음 (바인딩 주소 확인 필요)' }
    if ($Information -notmatch '^(\*|[0-9.]+|\[[0-9A-Fa-f:.%]+\]):(\d{1,5}):([^:]*)$') { return $answer }
    $port = [int]$Matches[2]
    $name = $Matches[3]
    $address = [ipaddress]::Any
    if ($Matches[1] -ne '*' -and ![ipaddress]::TryParse($Matches[1].Trim('[', ']'), [ref]$address)) { return $answer }
    if ($port -lt 1 -or $port -gt 65535) { return $answer }
    # 루프백 전용 바인딩은 앞단 서버가 TLS를 처리하는 구성일 수 있다.
    $local = [ipaddress]::IsLoopback($address)
    if ($address.Equals([ipaddress]::Any)) { $address = [ipaddress]::Loopback }
    elseif ($address.Equals([ipaddress]::IPv6Any)) { $address = [ipaddress]::IPv6Loopback }
    elseif (!$local) {
        $addresses = @([Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | ForEach-Object { $_.GetIPProperties().UnicastAddresses } | ForEach-Object { [string]$_.Address })
        if ([string]$address -notin $addresses) { $answer.Text = '요청하지 않음 (이 서버의 주소가 아님)'; return $answer }
    }
    if (!$name) { $name = [string]$address }
    if ([Uri]::CheckHostName($name) -eq 'Unknown') { $answer.Text = '요청하지 않음 (호스트 이름 확인 필요)'; return $answer }
    $request = $null
    $response = $null
    try {
        $request = [Net.HttpWebRequest]::Create([UriBuilder]::new('http', $address.ToString(), $port).Uri)
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.Timeout = [Threading.Timeout]::Infinite
        $request.ReadWriteTimeout = [Threading.Timeout]::Infinite
        $request.Host = [UriBuilder]::new('http', $name, $port).Uri.Authority
        $display = "GET $($request.RequestUri) (Host: $($request.Host), 리디렉션 미추적)"
        try {
            $pendingResponse = $request.GetResponseAsync()
            while (!$pendingResponse.IsCompleted) { Start-Sleep -Milliseconds 100 }
            $response = $pendingResponse.GetAwaiter().GetResult()
        } catch [Net.WebException] {
            $response = $_.Exception.Response
            if (-not $response) { Add-CiipCommandResult -Display $display -Value $null -Errors $_; throw }
        }
        $code = [int]$response.StatusCode
        $answer.Received = $true
        $answer.Text = "응답 코드 $code"
        if ($code -ge 200 -and $code -lt 300) {
            $answer.Success = $true
            if ($local) { $answer.Text += ', HTTPS 전환 없음 (루프백 전용이므로 앞단 서버의 TLS 처리 확인 필요)' }
            else { $answer.Plain = $true; $answer.Text += ', HTTPS 전환 없음' }
        } elseif ($code -in @(301,302,303,307,308)) {
            $destination = $null
            $https = [Uri]::TryCreate($request.RequestUri, [string]$response.Headers['Location'], [ref]$destination) -and $destination.Scheme -eq 'https'
            $answer.Text += if (!$response.Headers['Location']) { ', 이동할 주소 없음' } elseif ($https) { ", '/' 요청을 https://$($destination.Authority)로 전환 (다른 경로 확인 필요)" } else { ', HTTPS가 아닌 주소로 이동' }
            if ($response.Headers['Location']) { $answer.Text += " (Location: $($response.Headers['Location']))" }
        }
        Add-CiipCommandResult -Display $display -Value $answer.Text
    } catch { $answer.Received = $false; $answer.Text = '응답 확인 불가 (요청 실패)' }
    finally { if ($response) { $response.Close() } elseif ($request) { $request.Abort() } }
    return $answer
}

# 이 서버에서 보낸 요청의 응답만으로 판정할 수 없는 URL Rewrite 조건을 찾아 이유를 반환한다.
# 앞단 장비가 TLS를 처리할 때 쓰는 헤더, 실제 사용자 요청과 값이 다른 접속 주소가 대상이다.
function Get-IisRewriteNote([string]$SiteName, [bool]$NamedHost) {
    $note = ''
    $addressInput = if ($NamedHost) { 'REMOTE_ADDR' } else { 'HTTP_HOST|SERVER_NAME|REMOTE_ADDR' }
    foreach ($query in @(
        @{ PSPath = 'MACHINE/WEBROOT/APPHOST'; Filter = 'system.webServer/rewrite/globalRules' }
        @{ PSPath = 'MACHINE/WEBROOT/APPHOST'; Location = $SiteName; Filter = 'system.webServer/rewrite/rules' }
        @{ PSPath = "MACHINE/WEBROOT/APPHOST/$SiteName"; Filter = 'system.webServer/rewrite/rules' }
    )) {
        $location = if ($query.Location) { " -Location $(ConvertTo-CiipArgument $SiteName)" }
        $section = Invoke-CiipCommand { Get-WebConfiguration @query -ErrorAction Stop } `
            -Display "Get-WebConfiguration -PSPath $(ConvertTo-CiipArgument $query.PSPath)$location -Filter '$($query.Filter)' -ErrorAction Stop" `
            -Fields Collection -Nested @{Collection=@{name=$null;enabled=$null;action=@{type=$null};conditions=@{Collection=@{input=$null}}}}
        foreach ($rule in $section.Collection) {
            # 꺼진 규칙은 적용되지 않는다.
            if ([string]$rule.enabled -eq 'False') { continue }
            # HTTPS로 보내지 않는 것이 분명한 규칙은 접속 주소 조건을 확인하지 않는다.
            $redirect = [string]$rule.action.type -in '','Redirect','2' -and [string]$rule.action.url -notmatch '^\s*(http:|/(?!/))'
            foreach ($condition in $rule.conditions.Collection) {
                if ([string]$condition.input -match 'HTTP_(X_FORWARDED_(PROTO|SSL|SCHEME)|FRONT_END_HTTPS|X_ARR_SSL|CF_VISITOR|CLOUDFRONT_FORWARDED_PROTO)') {
                    return "URL Rewrite 조건에 $($Matches[0]) 사용, 앞단 장비의 TLS 처리 확인 필요"
                }
                if ($redirect -and [string]$condition.input -match "\{($addressInput)\}") {
                    $note = "URL Rewrite 전환 조건에 $($Matches[1]) 사용, 실제 접속 주소로 응답 확인 필요"
                }
            }
        }
    }
    return $note
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'CIIP_HTTP_HOST에 점검할 가상 호스트를 지정하고 리스너 및 대상 경로를 확인하세요.'
$commandExecuted = '실행 없음: CIIP_HTTP_HOST 미설정 또는 입력 형식 오류'
$commandOutput = '- 요청: 입력 확인 필요'
$locationDisplay = '$response.Headers.GetValues(''Location'') | Where-Object { $_ }'
$request = $null
$response = $null
$listed = $false
try {
    if (!$env:CIIP_HTTP_HOST) {
        # 지정한 호스트가 없으면 실행 중인 사이트의 HTTP 바인딩마다 요청한다.
        $listed = $true
        $commandExecuted = ''
        $commandOutput = '- 사이트: 확인 불가 (사이트 또는 바인딩 조회 실패)'
        $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Display 'Get-Website -ErrorAction Stop' -Fields Name,State,Bindings -Nested @{Bindings=@{Collection=@{protocol=$null;bindingInformation=$null}}})
        $plain = 0
        $observed = 0
        $received = 0
        $httpCount = 0
        $unread = 0
        $lines = @(foreach ($site in $sites) {
            $label = if ($site.Name) { $site.Name } else { '이름 확인 불가' }
            "- [$label] 사이트 상태: $(if ($site.State) { $site.State } else { '확인 불가' })"
            if ($null -eq $site.Bindings.Collection) { "- [$label] 바인딩: 확인 불가"; $unread++; continue }
            foreach ($binding in $site.Bindings.Collection) {
                $detail = '요청하지 않음 (HTTP 바인딩이 아님)'
                if ($binding.protocol -eq 'http') {
                    $httpCount++
                    $detail = "요청하지 않음 (실행 중인 사이트가 아님)"
                    if ($site.State -eq 'Started') {
                        $answer = Get-IisHttpBindingResponse ([string]$binding.bindingInformation)
                        if ($answer.Received) { $received++ }
                        if ($answer.Received -and $answer.Success) { $observed++ }
                        if ($answer.Plain) {
                            try {
                                $note = Get-IisRewriteNote ([string]$site.Name) ([string]$binding.bindingInformation -notmatch ':$')
                                if ($note) { $answer.Plain = $false; $answer.Text += " ($note)" }
                            } catch { $answer.Plain = $false; $answer.Text += ' (URL Rewrite 설정 확인 불가, 앞단 장비의 TLS 처리 확인 필요)' }
                        }
                        if ($answer.Plain) { $plain++ }
                        $detail = $answer.Text
                    }
                }
                "- [$label] $($binding.protocol) $($binding.bindingInformation): $detail"
            }
        })
        $plainText = if (!$httpCount -and !$unread) { '0개 (HTTP 바인딩 없음)' }
        elseif (!$received -and !$plain) { '확인 불가 (확인한 응답 없음)' }
        elseif ($unread -or $received -lt $httpCount) { "${observed}개 (응답을 확인한 바인딩 ${received}개 기준)" }
        else { "${observed}개" }
        if ($observed -gt $plain) {
            $plainText += "`n- 위 응답 중 앞단 TLS 또는 실제 접속 조건 확인 필요: $($observed - $plain)개"
        }
        $commandOutput = (@("- 사이트: $($sites.Count)개", "- HTTP 바인딩: ${httpCount}개$(if ($unread) { " (바인딩을 확인하지 못한 사이트 ${unread}개 제외)" })", "- HTTPS 전환 없이 정상 응답: $plainText") + $lines) -join "`n"
        if ($plain) { $finalResult = 'VULNERABLE' }
    } else {
        $name = $env:CIIP_HTTP_HOST
        $target = if ($env:CIIP_HTTPS_HOST) { $env:CIIP_HTTPS_HOST } else { $name }
        $port = if ($env:CIIP_HTTP_PORT) { [int]$env:CIIP_HTTP_PORT } else { 80 }
        $tlsPort = if ($env:CIIP_HTTPS_PORT) { [int]$env:CIIP_HTTPS_PORT } else { 443 }
        $path = if ($env:CIIP_HTTP_PATH) { $env:CIIP_HTTP_PATH } else { '/' }
        $address = if ($env:CIIP_HTTP_LOOPBACK) { [ipaddress]$env:CIIP_HTTP_LOOPBACK } else { [ipaddress]::Loopback }
        if (-not $name -or [Uri]::CheckHostName($name) -eq 'Unknown' -or
            [Uri]::CheckHostName($target) -eq 'Unknown' -or -not [ipaddress]::IsLoopback($address) -or
            $port -lt 1 -or $port -gt 65535 -or $tlsPort -lt 1 -or $tlsPort -gt 65535 -or
            $path -notmatch '^/(?!/)[!-~]*\z' -or $path -match '[#\\]') {
            throw '입력 형식 확인 필요'
        }
        $uri = [UriBuilder]::new('http', $address.ToString(), $port).Uri
        $request = [Net.HttpWebRequest]::Create([Uri]::new($uri, $path))
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.Timeout = [Threading.Timeout]::Infinite
        $request.ReadWriteTimeout = [Threading.Timeout]::Infinite
        $authority = [UriBuilder]::new('http', $name, $port).Uri.Authority
        $request.Host = $authority
        $commandExecuted = ''
        $display = "GET $($request.RequestUri.AbsoluteUri) (Host: $authority, 리디렉션 미추적)"
        try {
            $pendingResponse = $request.GetResponseAsync()
            while (!$pendingResponse.IsCompleted) { Start-Sleep -Milliseconds 100 }
            $response = $pendingResponse.GetAwaiter().GetResult()
        } catch [Net.WebException] {
            $response = $_.Exception.Response
            if (-not $response) {
                Add-CiipCommandResult -Display $display -Value $null -Errors $_
                throw
            }
        }
        $code = [int]$response.StatusCode
        Add-CiipCommandResult -Display $display -Value "StatusCode: $code"
        $commandOutput = "- HTTP 상태 코드: $code"
        $locations = @($response.Headers.GetValues('Location') | Where-Object { $_ })
        $locationCount = "Location: $($locations.Count)건"
        # HttpWebRequest는 중복 Location 헤더를 쉼표와 공백으로 합쳐 반환할 수 있다.
        # 표시에만 구분자 수를 사용하고 판정에는 GetValues 결과를 그대로 사용한다.
        $combined = $locations.Count -eq 1 -and $locations[0] -match ',[ \t]+'
        if ($combined) {
            $locationCount = "Location: $(($locations[0] -split ',[ \t]+').Count)건 (구분자 기준, GetValues 반환 1건)"
        }
        $commandOutput += "`n- $locationCount"
        $destination = $null
        $locationInfo = @($locationCount) + $locations
        try {
        if ($code -ge 200 -and $code -lt 300) {
            $finalResult = 'VULNERABLE'
        } elseif ($code -in @(301,302,303,307,308)) {
            if ($locations.Count -eq 0) {
                $finalResult = 'VULNERABLE'
            } elseif ($locations.Count -eq 1 -and $locations[0] -match '^[!-~]+\z' -and $locations[0] -notmatch '[\\,]') {
                $destination = [Uri]::new($request.RequestUri, $locations[0])
                $approved = [UriBuilder]::new('https', $target, $tlsPort).Uri
                if ($destination.Scheme -eq 'https' -and $destination.IdnHost -eq $approved.IdnHost -and
                    $destination.Port -eq $tlsPort -and -not $destination.UserInfo) {
                    $finalResult = 'GOOD'
                } elseif (-not $env:CIIP_HTTPS_HOST -and $destination.Scheme -eq 'https' -and
                    $destination.IdnHost -ne $approved.IdnHost -and -not $destination.UserInfo) {
                    # 목적지 호스트를 지정하지 않았으면 다른 HTTPS 호스트는 확인 대상이다.
                    $finalResult = 'MANUAL'
                } elseif (-not $env:CIIP_HTTPS_PORT -and $destination.Scheme -eq 'https' -and -not $destination.UserInfo -and
                    ($destination.IdnHost -eq $approved.IdnHost -or -not $env:CIIP_HTTPS_HOST)) {
                    # 목적지 포트를 지정하지 않았으면 다른 HTTPS 포트는 확인 대상이다.
                    $finalResult = 'MANUAL'
                } else { $finalResult = 'VULNERABLE' }
            }
        }
        } finally {
            if ($locations.Count -eq 1 -and !$combined) {
                if ($destination) {
                    $locationInfo += if ($locations[0] -match '^[A-Za-z][A-Za-z0-9+.-]*:') { '절대 주소' } else { '상대 주소' }
                    $locationInfo += "Scheme: $($destination.Scheme)", "IdnHost: $($destination.IdnHost)", "Port: $($destination.Port)"
                    $locationInfo += if ($destination.UserInfo) { "UserInfo: $($destination.UserInfo)" } else { 'UserInfo: 없음' }
                    $locationInfo += if ($destination.Query) { "목적지 쿼리: $($destination.Query)" } else { '목적지 쿼리: 없음' }
                } elseif ($code -in @(301,302,303,307,308)) {
                    $locationInfo += '해석 실패'
                } else { $locationInfo += '리디렉션 응답이 아니므로 해석하지 않음' }
            }
            Add-CiipCommandResult -Display $locationDisplay -Value $locationInfo
        }
        if ($finalResult -eq 'MANUAL' -and $locations.Count -eq 1) {
            $summary = '리디렉션 목적지의 호스트 또는 포트가 지정값과 다릅니다. 승인된 값이면 CIIP_HTTPS_HOST와 CIIP_HTTPS_PORT에 지정하세요.'
        }
        if ($finalResult -eq 'GOOD') {
            # Only the selected host was requested; other HTTP bindings stay unchecked.
            try {
                $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Display 'Get-Website -ErrorAction Stop' -Fields Name,Bindings -Nested @{Bindings=@{Collection=@{protocol=$null}}})
                $httpCount = 0
                foreach ($site in $sites) {
                    if ($null -eq $site.Bindings.Collection) { throw '바인딩 목록 조회 실패' }
                    foreach ($binding in $site.Bindings.Collection) {
                        if (!$binding.protocol) { throw '바인딩 프로토콜 확인 필요' }
                        if ($binding.protocol -eq 'http') {
                            $httpCount++
                            $commandOutput += "`n- HTTP 사이트 이름: $(if ($site.Name) { $site.Name } else { '확인 불가' })"
                        }
                    }
                }
                $commandOutput += "`n- HTTP 바인딩: ${httpCount}개"
                if ($httpCount -ne 1) { $finalResult = 'MANUAL' }
                if (!$httpCount) { $commandOutput += "`n- 응답 출처: 확인 불가 (IIS HTTP 바인딩 없음)" }
            } catch {
                $finalResult = 'MANUAL'
                $commandOutput += "`n- HTTP 바인딩: 확인 불가 (사이트 또는 바인딩 조회 실패)"
            }
            if ($finalResult -eq 'MANUAL') { $summary = '확인하지 않은 다른 HTTP 사이트나 바인딩이 있을 수 있습니다. 사이트·바인딩별 리디렉션을 확인하세요.' }
        }
    }
    if ($finalResult -eq 'GOOD') {
        $status = '양호'
        $summary = '선택한 HTTP 경로가 지정된 HTTPS 호스트와 포트로 리디렉션됩니다.'
    } elseif ($finalResult -eq 'VULNERABLE') {
        $status = '취약'
        $summary = if ($listed) { 'HTTPS로 전환하지 않고 HTTP 요청에 정상 응답하는 IIS 사이트가 있습니다. 앞단에서 TLS를 종료하면 해당 종단의 설정도 확인하세요.' }
            else { '선택한 HTTP 경로가 지정된 HTTPS 목적지로 리디렉션되지 않습니다.' }
    } elseif ($listed) {
        $summary = '사이트별 HTTP 바인딩과 응답을 확인하고, 모든 경로가 HTTPS로 전환되는지 CIIP_HTTP_HOST와 CIIP_HTTP_PATH를 지정해 확인하세요.'
    }
} catch {
    if (!$listed) { $commandOutput = '- 요청: 로컬 리스너 또는 리디렉션 응답 확인 필요' }
} finally {
    if ($response) { $response.Close() }
    elseif ($request) { $request.Abort() }
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = 'HTTP 차단 및 HTTPS로 Redirection 활성화를 통해 평문으로 전송되는 데이터를 암호화하여 공격자의 데이터 스니핑에 대비하기 위함'
$threat = 'HTTP 통신은 암호화 전송이 아닌 평문 전송을 하므로 공격자가 스니핑을 시도할 경우 관리자의 ID, 비밀번호가 노출되어 악의적 사용자가 관리자 계정을 탈취할 수 있는 위험이 존재함'
$criteria_good = 'HTTP 접근 시 HTTPSRedirection이 활성화된 경우'
$criteria_bad = 'HTTP 접근 시 HTTPSRedirection이 비활성화된 경우'
$remediation = 'HTTP Redirection 활성화 설정'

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
