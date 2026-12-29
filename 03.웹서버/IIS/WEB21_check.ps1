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

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'CIIP_HTTP_HOST에 점검할 가상 호스트를 지정하고 리스너 및 대상 경로를 확인하세요.'
$commandExecuted = '실행 없음: CIIP_HTTP_HOST 미설정 또는 입력 형식 오류'
$commandOutput = '- 요청: 입력 확인 필요'
$locationDisplay = '$response.Headers.GetValues(''Location'') | Where-Object { $_ }'
$request = $null
$response = $null
try {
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
    $query = if ($request.RequestUri.Query) { '있음 (생략)' } else { '없음' }
    $display = "GET $($request.RequestUri.GetLeftPart([UriPartial]::Path)) (Host: $authority, 요청 쿼리: $query, 리디렉션 미추적)"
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
    $locationInfo = @($locationCount)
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
                $locationInfo += if ($destination.UserInfo) { 'UserInfo: 있음 (생략)' } else { 'UserInfo: 없음' }
                $locationInfo += if ($destination.Query) { '목적지 쿼리: 있음 (생략)' } else { '목적지 쿼리: 없음' }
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
    if ($finalResult -eq 'GOOD') {
        $status = '양호'
        $summary = '선택한 HTTP 경로가 지정된 HTTPS 호스트와 포트로 리디렉션됩니다.'
    } elseif ($finalResult -eq 'VULNERABLE') {
        $status = '취약'
        $summary = '선택한 HTTP 경로가 지정된 HTTPS 목적지로 리디렉션되지 않습니다.'
    }
} catch {
    $commandOutput = '- 요청: 로컬 리스너 또는 리디렉션 응답 확인 필요'
} finally {
    if ($response) { $response.Close() }
    elseif ($request) { $request.Abort() }
    Stop-CiipWorkspace
}

if (!$commandExecuted) {
    $commandOutput += "`n- 표시 범위: 민감정보 보호를 위해 쿼리 값·목적지 경로·인증정보·기타 헤더·본문 생략"
}
# 2. lib를 통한 결과 저장
$purpose = 'HTTP 차단 및 HTTPS로 Redirection 활성화를 통해 평문으로 전송되는 데이터를 암호화하여 공격자의 데이터 스니핑에 대비하기 위함'
$threat = 'HTTP 통신은 암호화 전송이 아닌 평문 전송을 하므로 공격자가 스니핑을 시도할 경우 관리자의 ID, 비밀번호가 노출되어 악의적 사용자가 관리자 계정을 탈취할 수 있는 위험이 존재함'
$criteria_good = 'HTTP 접근 시 HTTPSRedirection이 활성화된 경우'
$criteria_bad = 'HTTP 접근 시 HTTPSRedirection이 비활성화된 경우'
$remediation = 'HTTP Redirection 활성화 설정'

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
