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
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# Microsoft FTP 이외의 FTP 서버는 이 항목의 설정 조회 범위 밖이므로 양호를 확정하지 않는다.
function Get-OtherFtpEvidence {
    param([switch]$IisUsesPort21)
    try {
        $running = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop } | Where-Object { $_.Status -eq 'Running' })
        $found = @($running | Where-Object {
            # SFTP, TFTP, FTP 클라이언트라는 말을 빼고도 FTP 서버로 보이는 이름만 센다. 이름에 FTP가 없는 제품은 따로 적는다.
            $_.Name -notmatch '^(FTPSVC|MSFTPSVC)$' -and
            ($_.Name -match '^(Cerberus|Xlight)FTP( *Server)?$' -or
             $_.DisplayName -match '^(Cerberus|Xlight)FTP( *Server)?$' -or
             ("$($_.Name)|$($_.DisplayName)" -replace '[ts]ftp|softp|ftps? client(?!.*server)', '') -match 'ftp|filezilla|serv-u|globalscape')
        } | ForEach-Object { "서비스 $($_.Name)" })
        # 21번에서 시작된 IIS FTP 사이트가 없으면 21번을 받는 프로그램은 IIS FTP가 아니다.
        if (!$IisUsesPort21) {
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

function Get-FtpSslValue($Ssl, $Manager, $Name) {
    $attribute = Invoke-CiipCommand { $Ssl.GetAttribute($Name) } -Fields Value,IsInheritedFromDefaultValue `
        -Display "`$Ssl.GetAttribute($(ConvertTo-CiipArgument $Name))"
    if ($null -eq $attribute) { return }
    if ($attribute.IsInheritedFromDefaultValue) {
        try {
            $defaults = $Manager.SiteDefaults.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('ssl')
        } catch {
            Add-CiipCommandResult -Display '$Manager.SiteDefaults.GetChildElement(''ftpServer'').GetChildElement(''security'').GetChildElement(''ssl'')' -Errors $_
            throw
        }
        Add-CiipCommandResult -Display '$Manager.SiteDefaults.GetChildElement(''ftpServer'').GetChildElement(''security'').GetChildElement(''ssl'')' -Value (Format-CiipValue $defaults)
        try {
            $defaultValue = $defaults.GetAttributeValue($Name)
        } catch {
            Add-CiipCommandResult -Display "`$defaults.GetAttributeValue($(ConvertTo-CiipArgument $Name))" -Errors $_
            throw
        }
        Add-CiipCommandResult -Display "`$defaults.GetAttributeValue($(ConvertTo-CiipArgument $Name))" -Value $defaultValue
        return $defaultValue
    }
    return $attribute.Value
}

$finalResult = 'MANUAL'
$details = @()
$reasons = @()
$commandExecuted = '실행 없음: FTP 서비스 조회 전 중단'
$manager = $null
try {
    $services = @(Invoke-CiipCommand { Get-Service -Name 'FTPSV[C]','MSFTPSV[C]' -ErrorAction Stop })
    $uncertain = $false
    $exposed = $false
    $inspect = $false
    $iisPort21 = $false
    foreach ($svc in $services) {
        $details += "- $($svc.Name): $($svc.Status)"
        if ($svc.Status -eq 'Stopped') { continue }
        if ($svc.Name -eq 'FTPSVC' -and $svc.Status -eq 'Running') { $inspect = $true }
        else { $uncertain = $true }
    }
    if ($services.Count -eq 0) { $details += '- Windows 기본 FTP 서비스: 없음' }
    if ($inspect) {
        $assembly = Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll'
        Invoke-CiipCommand { Add-Type -Path $assembly -ErrorAction Stop } `
            -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly) -ErrorAction Stop"
        try {
            $manager = New-Object -TypeName Microsoft.Web.Administration.ServerManager
        } catch {
            Add-CiipCommandResult -Display 'New-Object -TypeName Microsoft.Web.Administration.ServerManager' -Errors $_
            throw
        }
        Add-CiipCommandResult -Display 'New-Object -TypeName Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
        try {
            $sites = $manager.Sites
        } catch {
            Add-CiipCommandResult -Display '$manager.Sites' -Errors $_
            throw
        }
        Add-CiipCommandResult -Display '$manager.Sites' -Value $sites -Fields Name,Bindings `
            -Nested @{ Bindings = 'Protocol','BindingInformation' }
        if ($null -eq $sites) { throw '사이트 목록 조회 실패' }
        # FTP 서비스가 실행 중이면 중지된 사이트도 설정대로 판정한다.
        $ftpSites = 0
        foreach ($site in $sites) {
            try {
                if (!$site.Name -or $null -eq $site.Bindings) { throw '바인딩 조회 미완료' }
                $explicit = $false
                $ftpBinding = $false
                $port21 = $false
                foreach ($binding in $site.Bindings) {
                    if (!$binding.Protocol) { $uncertain = $true; continue }
                    if ($binding.Protocol -ne 'ftp') { continue }
                    $ftpBinding = $true
                    if ($binding.BindingInformation -match '^.+:([0-9]{1,5}):[^:]*$' -and
                        [int]$Matches[1] -gt 0 -and [int]$Matches[1] -le 65535) {
                        if ([int]$Matches[1] -ne 990) { $explicit = $true }
                        if ([int]$Matches[1] -eq 21) { $port21 = $true }
                    } else { $uncertain = $true }
                }
                if (!$ftpBinding) { continue }
                $ftpSites++
                try {
                    $ftp = $site.GetChildElement('ftpServer')
                } catch {
                    Add-CiipCommandResult -Display '$site.GetChildElement(''ftpServer'')' -Errors $_
                    throw
                }
                Add-CiipCommandResult -Display '$site.GetChildElement(''ftpServer'')' -Value (Format-CiipValue $ftp)
                try {
                    $state = [string]$ftp['state']
                } catch {
                    Add-CiipCommandResult -Display '$ftp[''state'']' -Errors $_
                    throw
                }
                Add-CiipCommandResult -Display '$ftp[''state'']' -Value $state
                $details += "- $($site.Name) FTP 상태: $state"
                if ($state -notin 'Started','1','Stopped','3') {
                    $uncertain = $true
                    $reasons += "$($site.Name) 사이트의 FTP 상태를 확인하지 못했습니다."
                }
                if ($port21 -and $state -in 'Started','1') { $iisPort21 = $true }
                try {
                    $ssl = $ftp.GetChildElement('security').GetChildElement('ssl')
                } catch {
                    Add-CiipCommandResult -Display '$ftp.GetChildElement(''security'').GetChildElement(''ssl'')' -Errors $_
                    throw
                }
                Add-CiipCommandResult -Display '$ftp.GetChildElement(''security'').GetChildElement(''ssl'')' -Value (Format-CiipValue $ssl)
                $control = [string](Get-FtpSslValue $ssl $manager 'controlChannelPolicy')
                $data = [string](Get-FtpSslValue $ssl $manager 'dataChannelPolicy')
                $cert = Get-FtpSslValue $ssl $manager 'serverCertHash'
                $hasCert = ($cert -is [byte[]] -and $cert.Length -gt 0) -or ([string]$cert -match '^[0-9a-fA-F]{40}$')
                $details += "- $($site.Name) 제어 채널: $control"
                $details += "- $($site.Name) 데이터 채널: $data"
                $details += "- $($site.Name) 인증서 지정: $(if ($hasCert) { '있음' } else { '미확인' })"
                if ($control -in 'SslRequire','1' -and $data -in 'SslRequire','1' -and $hasCert) { continue }
                $weakControl = $control -in 'SslAllow','0','SslRequireCredentialsOnly','2'
                $weakData = $data -in 'SslAllow','0','SslDeny','2'
                if ($explicit -and (($control -in 'SslAllow','0') -or ($hasCert -and ($weakControl -or $weakData)))) { $exposed = $true }
                else { $uncertain = $true }
            } catch {
                $uncertain = $true
                $details += "- $($site.Name) FTP 구성: 확인 불가"
                $reasons += "$($site.Name) 사이트의 FTP 구성을 읽지 못했습니다."
            }
        }
    }
    if ($inspect -and !$ftpSites) {
        $details += '- IIS FTP 사이트: 확인된 사이트 없음 (서비스 실행 중)'
        $reasons += 'FTP 서비스는 실행 중이지만 IIS FTP 사이트를 찾지 못했습니다.'
        $uncertain = $true
    }
    if ($exposed) { $finalResult = 'VULNERABLE' }
    elseif (!$uncertain) { $finalResult = 'GOOD' }
} catch { $details += '- Windows FTP 서비스 또는 설정: 확인 불가' }
finally { if ($null -ne $manager) { $manager.Dispose() } }
if ($finalResult -eq 'GOOD') {
    $otherFtp = @(Get-OtherFtpEvidence -IisUsesPort21:$iisPort21)
    if ($otherFtp.Count) {
        $finalResult = 'MANUAL'
        $details += "- 타사 FTP: $($otherFtp -join ', ')"
        $reasons += "Windows 기본 FTP가 아닌 FTP 서버를 확인하세요: $($otherFtp -join ', ')."
    }
}
$commandOutput = $details -join "`n"
switch ($finalResult) {
    'GOOD' { $status = '양호'; $summary = 'Windows 기본 FTP를 사용하지 않거나 모든 IIS FTP 사이트에서 양쪽 채널에 TLS를 요구합니다.' }
    'VULNERABLE' { $status = '취약'; $summary = 'IIS FTP 사이트에서 평문 제어 또는 데이터 채널을 허용합니다.' }
    default { $status = '수동진단'; $summary = (@($reasons) + '서비스 상태, 사이트별 바인딩 및 제어·데이터 채널의 실효 TLS 정책을 확인하세요.') -join ' ' }
}

# 2. lib를 통한 결과 저장
$purpose = "인증 정보가 기본적으로 평문 전송되는 취약한 프로토콜인 FTP의 사용을 제한하기 위함"
$threat = "OS에서 제공하는 기본적인 FTP 서비스를 사용할 경우 계정과 패스워드가 암호화되지 않은 채로 전송되어 Sniffer에 의한 계정 정보의 노출 위험이 존재함"
$criteria_good = "FTP 서비스를 사용하지 않는 경우 또는 SecureFTP 서비스를 사용하는 경우"
$criteria_bad = "암호화되지 않는 FTP 서비스를 사용하는 경우"
$remediation = "FTP 서비스가 필요하지 않다면 서비스 중지 또는 SecureFTP 응용 프로그램 사용"

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
} catch { $commandOutput += "`n- 참고 추가 조회: 확인 불가" }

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
