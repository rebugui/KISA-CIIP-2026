# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-24
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : FTP 접근 제어 설정
# @Description : FTP 서비스의 IP 기반 접근 제어로 무단 접속 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-24"
$ITEM_NAME = "FTP 접근 제어 설정"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# IIS FTP restrictions are committed at the master, site or URL location in ApplicationHost.config.
function Get-FtpRestrictionResult {
    param($Section, [hashtable]$Facts)
    try {
        $default = $Section['allowUnlisted']
    } catch {
        Add-CiipCommandResult -Display '$Section[''allowUnlisted'']' -Errors $_
        throw
    }
    Add-CiipCommandResult -Display '$Section[''allowUnlisted'']' -Value (Format-CiipValue $default)
    try {
        $rules = $Section.GetCollection()
    } catch {
        Add-CiipCommandResult -Display '$Section.GetCollection()' -Errors $_
        throw
    }
    $Facts.Count = if ($null -eq $rules) { '확인 불가' } else { $rules.Count }
    $Facts.Lines = foreach ($rule in $rules) {
        $action = if ($rule['allowed'] -isnot [bool]) { '확인 불가' } elseif ($rule['allowed']) { '허용' } else { '차단' }
        $ipText = if ($rule['ipAddress']) { $rule['ipAddress'] } else { '미지정' }
        $maskText = if ($rule['subnetMask']) { $rule['subnetMask'] } else { '미지정' }
        $domainText = if ($rule['domainName']) { $rule['domainName'] } else { '미지정' }
        "$action, IP $ipText, 마스크 $maskText, 도메인 $domainText"
    }
    $Facts.Access = if ($default -isnot [bool]) { '확인 불가' } elseif ($default) { '허용' } else { '차단' }
    Add-CiipCommandResult -Display '$Section.GetCollection()' -Value $rules -Fields allowed,ipAddress,subnetMask,domainName
    if ($default -isnot [bool] -or $null -eq $rules) { return 'MANUAL' }
    $allowedHosts = 0
    foreach ($rule in $rules) {
        $allowed = $rule['allowed']
        if ($allowed -isnot [bool]) { return 'MANUAL' }
        if ($allowed -eq $default) { continue }
        # For DNS and subnet exceptions the effective address set needs separate review.
        $ip = $null
        $address = [string]$rule['ipAddress']
        $mask = [string]$rule['subnetMask']
        if ($rule['domainName'] -or ($mask -and $mask -ne '255.255.255.255') -or
            ![Net.IPAddress]::TryParse($address, [ref]$ip) -or
            $ip.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $ip.ToString() -ne $address) {
            return 'MANUAL'
        }
        if ($allowed) { $allowedHosts++ }
    }
    if ($default) { return 'VULNERABLE' }
    if ($allowedHosts -and [string]$Section.OverrideModeEffective -eq 'Deny') { return 'GOOD' }
    return 'MANUAL'
}

# Microsoft FTP 이외의 FTP 서버는 이 항목의 설정 조회 범위 밖이므로 양호를 확정하지 않는다.
function Get-OtherFtpEvidence {
    param([switch]$NoSites, [switch]$RequireAbsent)
    try {
        $all = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop })
        if ($NoSites) {
            if (!$all.Count) { return '서비스 목록 확인 불가' }
            foreach ($entry in $all) {
                if ($entry.Name -in 'FTPSVC','MSFTPSVC' -and ($RequireAbsent -or $entry.Status -ne 'Stopped')) {
                    return "$($entry.Name) $($entry.Status)"
                }
            }
        }
        $running = @($all | Where-Object { $_.Status -eq 'Running' })
        $found = @($running | Where-Object {
            ($_.Name -match 'ftp|filezilla' -or $_.DisplayName -match 'ftp|filezilla') -and
            $_.Name -notmatch '^(FTPSVC|MSFTPSVC)$' -and "$($_.Name) $($_.DisplayName)" -notmatch 'tftp|sftp'
        } | ForEach-Object { "서비스 $($_.Name)" })
        if (-not @($running | Where-Object { $_.Name -match '^(FTPSVC|MSFTPSVC)$' }).Count) {
            try {
                $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            } catch {
                Add-CiipCommandResult -Display '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()' -Errors $_
                throw
            }
            Add-CiipCommandResult -Display '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()' -Value (Format-CiipValue $network)
            if (@(Invoke-CiipCommand { $network.GetActiveTcpListeners() } | Where-Object { $_.Port -eq 21 }).Count) { $found += 'TCP 21 수신' }
        }
        return $found
    } catch {
        return "타사 FTP 실행 여부 조회 실패 ($($_.Exception.GetType().Name))"
    }
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IIS FTP의 마스터, 사이트, 하위 경로별 실효 IP 제한을 확인하십시오.'
$commandExecuted = '실행 없음: IIS 구성 조회 전 중단'
$details = @()
$exposed = @()
$incomplete = $false
$manager = $null
$pendingQuery = $null
$ruleFacts = @{}
$noSites = $false
$dllMissing = $false
try {
    $dll = Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll'
    try {
        Invoke-CiipCommand { Add-Type -Path $dll -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
    } catch {
        $dllMissing = $_.Exception -is [IO.FileNotFoundException] -or $_.FullyQualifiedErrorId -like '*PathNotFound*'
        if (!$dllMissing -and $_.Exception -is [Management.Automation.ParameterBindingException]) {
            $exists = Invoke-CiipCommand { Test-Path -LiteralPath $dll -ErrorAction Stop } `
                -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
            $dllMissing = $exists -is [bool] -and !$exists
        }
        throw
    }
    $pendingQuery = 'New-Object -TypeName Microsoft.Web.Administration.ServerManager'
    $manager = New-Object -TypeName Microsoft.Web.Administration.ServerManager
    Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $manager)
    $pendingQuery = '$manager.GetApplicationHostConfiguration()'
    $config = $manager.GetApplicationHostConfiguration()
    Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $config)
    $pendingQuery = $null
    $sites = Read-CiipIisSites $manager
    $ftpSites = @()
    foreach ($site in $sites) {
        if (!$site.Name -or $null -eq $site.Bindings) { $incomplete = $true; continue }
        $protocols = @($site.Bindings | ForEach-Object { $_.Protocol })
        if ($protocols -contains 'ftp') { $ftpSites += $site.Name }
        if ($protocols -contains $null -or $protocols -contains '') { $incomplete = $true }
    }
    if ($ftpSites.Count) {
        $sectionName = 'system.ftpServer/security/ipSecurity'
        $scopes = @($ftpSites)
        try {
            $pendingQuery = '$config.GetLocationPaths()'
            $locations = $config.GetLocationPaths()
            Add-CiipCommandResult -Display $pendingQuery -Value $locations
            $pendingQuery = $null
            foreach ($path in $locations) {
                if ($path -and $path.Contains('/') -and ($path.Split('/')[0] -in $ftpSites)) { $scopes += $path }
            }
            $pendingQuery = "`$config.GetSection($(ConvertTo-CiipArgument $sectionName))"
            $master = $config.GetSection($sectionName)
            Add-CiipCommandResult -Display $pendingQuery -Value $master -Fields OverrideModeEffective
            $pendingQuery = $null
            $masterVerdict = Get-FtpRestrictionResult $master $ruleFacts
            $details += "- 마스터 미등록 IP 접근: $($ruleFacts.Access)"
            foreach ($line in $ruleFacts.Lines) { $details += "- 마스터 규칙: $line" }
            if ($masterVerdict -ne 'GOOD') { $incomplete = $true }
        } catch {
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
            $details += '- 마스터 또는 위치 목록: 확인 불가'
            $incomplete = $true
        }
        foreach ($scope in ($scopes | Sort-Object -Unique)) {
            try {
                $pendingQuery = "`$config.GetSection($(ConvertTo-CiipArgument $sectionName), $(ConvertTo-CiipArgument $scope))"
                $section = $config.GetSection($sectionName, $scope)
                Add-CiipCommandResult -Display $pendingQuery -Value $section -Fields OverrideModeEffective
                $pendingQuery = $null
                $verdict = Get-FtpRestrictionResult $section $ruleFacts
                $details += "- $scope 미등록 IP 접근: $($ruleFacts.Access)"
                $details += "- $scope 규칙 수: $($ruleFacts.Count)"
                $details += "- $scope OverrideModeEffective: $($section.OverrideModeEffective)"
                foreach ($line in $ruleFacts.Lines) { $details += "- $scope 규칙: $line" }
                if ($verdict -eq 'VULNERABLE') { $exposed += $scope }
                if ($verdict -eq 'MANUAL') { $incomplete = $true }
            } catch {
                if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
                $details += "- $scope FTP 접근 제한: 확인 불가"
                $incomplete = $true
            }
        }
    } else {
        $noSites = !$incomplete
        $details += $(if ($noSites) { '- IIS FTP 바인딩: 없음' } else { '- IIS FTP 바인딩: 확인 불가' })
    }
    # IIS 6 방식 FTP 서비스(MSFTPSVC)는 ApplicationHost.config에 나타나지 않는다.
    try {
        $legacy = Invoke-CiipCommand { Get-Service -Name 'MSFTPSVC' -ErrorAction Stop }
        $details += "- MSFTPSVC: $(if ($legacy.Status) { $legacy.Status } else { '확인 불가' })"
        if (!$legacy -or $legacy.Status -ne 'Stopped') {
            $incomplete = $true
        }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName*') {
            $details += '- MSFTPSVC: 확인 불가'
            $incomplete = $true
        } else {
            $details += '- MSFTPSVC: 미설치'
        }
    }
    if ($exposed.Count) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = "목록에 없는 IP 주소의 FTP 접근을 허용하는 위치: $($exposed -join ', ')"
    } elseif (!$incomplete) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = if ($ftpSites.Count) { '마스터 및 모든 FTP 위치에서 미등록 IP 접근이 차단되며 개별 IPv4 허용 규칙이 확인됩니다.' } else { 'IIS 사이트에 FTP 바인딩이 없습니다.' }
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $details += '- IIS 구성: 확인 불가'
} finally {
    if ($null -ne $manager) { $manager.Dispose() }
}
if ($dllMissing) {
    try {
        $role = @(Invoke-CiipCommand { Get-WindowsFeature -Name Web-Ftp-Service -ErrorAction Stop } -Fields Name,Installed)
        $noSites = $role.Count -eq 1 -and $role[0].Name -eq 'Web-Ftp-Service' -and $role[0].Installed -is [bool] -and !$role[0].Installed
        $details += "- Web-Ftp-Service: $(if ($noSites) { '미설치' } else { '미설치 확인 불가' })"
    } catch { $details += '- Web-Ftp-Service: 조회 실패' }
}
if ($finalResult -eq 'GOOD' -or ($dllMissing -and $noSites)) {
    $otherFtp = @(Get-OtherFtpEvidence -NoSites:$noSites -RequireAbsent:$dllMissing)
    if ($noSites -and !$otherFtp.Count) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'FTP 미사용으로 확인했습니다.'
        $details += '- FTP 사용 여부: 미사용'
    }
    if ($otherFtp.Count) {
        $finalResult = 'MANUAL'
        $status = '수동진단'
        $summary = "FTP 사용 여부 또는 추가 FTP 서버를 확인해야 합니다. 해당 서버의 설정을 확인하세요: $($otherFtp -join ', ')"
        $details += "- FTP 추가 확인: $($otherFtp -join ', ')"
    }
}
$commandOutput = $details -join [Environment]::NewLine

# 2. lib를 통한 결과 저장
$purpose = "FTP 접근 시 특정 IP 주소에 대해 콘텐츠 접근을 허용하여 서비스 보안성을 강화하기 위함"
$threat = "FTP 프로토콜은 로그온 시 지정된 자격 증명이나 데이터 자체가 암호화되지 않고 모든 자격 증명을 일반 텍스트로 네트워크를 통해 전송되는 특성상 서버 클라이언트 간 트래픽 스니 핑을 통해 인증 정보가 쉽게 노출될 위험이 존재함"
$criteria_good = "특정 IP 주소에서만 FTP 서버에 접속하도록 접근 제어 설정을 적용한 경우"
$criteria_bad = "특정 IP 주소에서만 FTP 서버에 접속하도록 접근 제어 설정을 적용하지 않는 경우 ※조치 시 마스터 속성과 모든 사이트에 적용함"
$remediation = "특정 IP 주소에서만 FTP 서버에 접속하도록 접근 제어 설정"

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
    -GuidelineRemediation $remediation

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
