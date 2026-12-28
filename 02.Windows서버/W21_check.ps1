# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-21
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 암호화되지 않는 FTP 서비스 비활성화
# @Description : FTP 서비스 비활성화로 평문 암호 전송 방지 및 데이터 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-21"
$ITEM_NAME = "암호화되지 않는 FTP 서비스 비활성화"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# Microsoft FTP 이외의 FTP 서버는 이 항목의 설정 조회 범위 밖이므로 양호를 확정하지 않는다.
function Get-OtherFtpEvidence {
    try {
        $script:commandExecuted += '; Get-Service'
        $running = @(Get-Service -ErrorAction Stop | Where-Object { $_.Status -eq 'Running' })
        $found = @($running | Where-Object {
            ($_.Name -match 'ftp|filezilla' -or $_.DisplayName -match 'ftp|filezilla') -and
            $_.Name -notmatch '^(FTPSVC|MSFTPSVC)$' -and "$($_.Name) $($_.DisplayName)" -notmatch 'tftp|sftp'
        } | ForEach-Object { "서비스 $($_.Name)" })
        if (-not @($running | Where-Object { $_.Name -match '^(FTPSVC|MSFTPSVC)$' }).Count) {
            $script:commandExecuted += '; [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() (TCP 21)'
            $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            if (@($network.GetActiveTcpListeners() | Where-Object { $_.Port -eq 21 }).Count) { $found += 'TCP 21 수신' }
        }
        return $found
    } catch {
        return "타사 FTP 실행 여부 조회 실패 ($($_.Exception.GetType().Name))"
    }
}

function Get-FtpSslValue($Ssl, $Manager, $Name) {
    $attribute = $Ssl.GetAttribute($Name)
    if ($null -eq $attribute) { return }
    if ($attribute.IsInheritedFromDefaultValue) {
        $defaults = $Manager.SiteDefaults.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('ssl')
        return $defaults.GetAttributeValue($Name)
    }
    return $attribute.Value
}

$finalResult = 'MANUAL'
$details = @()
$commandExecuted = 'Get-Service -Name ''FTPSV[C]'',''MSFTPSV[C]'''
$manager = $null
try {
    $services = @(Get-Service -Name 'FTPSV[C]','MSFTPSV[C]' -ErrorAction Stop)
    $uncertain = $false
    $exposed = $false
    $inspect = $false
    foreach ($svc in $services) {
        $details += "$($svc.Name): $($svc.Status)"
        if ($svc.Status -eq 'Stopped') { continue }
        if ($svc.Name -eq 'FTPSVC' -and $svc.Status -eq 'Running') { $inspect = $true }
        else { $uncertain = $true }
    }
    if ($services.Count -eq 0) { $details += 'Windows 기본 FTP 서비스가 없습니다.' }
    if ($inspect) {
        Add-Type -Path (Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll') -ErrorAction Stop
        $manager = New-Object -TypeName Microsoft.Web.Administration.ServerManager
        $commandExecuted += '; (New-Object Microsoft.Web.Administration.ServerManager).Sites (Bindings)'
        $sites = $manager.Sites
        if ($null -eq $sites) { throw '사이트 목록 조회 실패' }
        foreach ($site in $sites) {
            try {
                if (!$site.Name -or $null -eq $site.Bindings) { throw '바인딩 조회 미완료' }
                $explicit = $false
                $ftpBinding = $false
                foreach ($binding in $site.Bindings) {
                    if (!$binding.Protocol) { $uncertain = $true; continue }
                    if ($binding.Protocol -ne 'ftp') { continue }
                    $ftpBinding = $true
                    if ($binding.BindingInformation -match '^.+:([0-9]{1,5}):[^:]*$' -and
                        [int]$Matches[1] -gt 0 -and [int]$Matches[1] -le 65535) {
                        if ([int]$Matches[1] -ne 990) { $explicit = $true }
                    } else { $uncertain = $true }
                }
                if (!$ftpBinding) { continue }
                $commandExecuted += "; Sites['$($site.Name)'] ftpServer (state)"
                $ftp = $site.GetChildElement('ftpServer')
                $state = [string]$ftp['state']
                $details += "$($site.Name) FTP: $state"
                if ($state -in 'Stopped','3') { continue }
                if ($state -notin 'Started','1') { $uncertain = $true; continue }
                $commandExecuted += "; Sites['$($site.Name)'] ftpServer/security/ssl (controlChannelPolicy, dataChannelPolicy, serverCertHash)"
                $ssl = $ftp.GetChildElement('security').GetChildElement('ssl')
                $control = [string](Get-FtpSslValue $ssl $manager 'controlChannelPolicy')
                $data = [string](Get-FtpSslValue $ssl $manager 'dataChannelPolicy')
                $cert = Get-FtpSslValue $ssl $manager 'serverCertHash'
                $hasCert = ($cert -is [byte[]] -and $cert.Length -gt 0) -or ([string]$cert -match '^[0-9a-fA-F]{40}$')
                $details += "$($site.Name) 제어 채널: $control, 데이터 채널: $data, 인증서 지정: $hasCert"
                if ($control -in 'SslRequire','1' -and $data -in 'SslRequire','1' -and $hasCert) { continue }
                $weakControl = $control -in 'SslAllow','0','SslRequireCredentialsOnly','2'
                $weakData = $data -in 'SslAllow','0','SslDeny','2'
                if ($explicit -and (($control -in 'SslAllow','0') -or ($hasCert -and ($weakControl -or $weakData)))) { $exposed = $true }
                else { $uncertain = $true }
            } catch {
                $uncertain = $true
                $details += "$($site.Name) FTP 구성 조회 미완료 ($($_.Exception.GetType().Name))."
            }
        }
    }
    if ($exposed) { $finalResult = 'VULNERABLE' }
    elseif (!$uncertain) { $finalResult = 'GOOD' }
} catch { $details += "Windows FTP 서비스 조회 미완료 ($($_.Exception.GetType().Name))." }
finally { if ($null -ne $manager) { $manager.Dispose() } }
if ($finalResult -eq 'GOOD') {
    $otherFtp = @(Get-OtherFtpEvidence)
    if ($otherFtp.Count) {
        $finalResult = 'MANUAL'
        $details += "타사 FTP: $($otherFtp -join ', ')"
    }
}
$commandOutput = $details -join "`n"
switch ($finalResult) {
    'GOOD' { $status = '양호'; $summary = 'Windows 기본 FTP를 사용하지 않거나 실행 중인 모든 IIS FTP 사이트에서 양쪽 채널에 TLS를 요구합니다.' }
    'VULNERABLE' { $status = '취약'; $summary = '실행 중인 IIS FTP 사이트에서 평문 제어 또는 데이터 채널을 허용합니다.' }
    default { $status = '수동진단'; $summary = '서비스 상태, 사이트별 바인딩 및 제어·데이터 채널의 실효 TLS 정책을 확인하세요.' }
}

# 2. lib를 통한 결과 저장
$purpose = "인증 정보가 기본적으로 평문 전송되는 취약한 프로토콜인 FTP의 사용을 제한하기 위함"
$threat = "OS에서 제공하는 기본적인 FTP 서비스를 사용할 경우 계정과 패스워드가 암호화되지 않은 채로 전송되어 Sniffer에 의한 계정 정보의 노출 위험이 존재함"
$criteria_good = "FTP 서비스를 사용하지 않는 경우 또는 SecureFTP 서비스를 사용하는 경우"
$criteria_bad = "암호화되지 않는 FTP 서비스를 사용하는 경우"
$remediation = "FTP 서비스가 필요하지 않다면 서비스 중지 또는 SecureFTP 응용 프로그램 사용"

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
