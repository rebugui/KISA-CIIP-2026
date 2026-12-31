# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-23
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 공유 서비스에 대한 익명 접근 제한 설정
# @Description : 공유 폴더의 익명 접근 제한으로 무단 데이터 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-23"
$ITEM_NAME = "공유 서비스에 대한 익명 접근 제한 설정"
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

$commandExecuted = '실행 없음: 서비스 조회 전 중단'
$pendingQuery = $null
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '공유 서비스의 익명 인증 설정을 확인하십시오.'
$ftpFacts = @()
$anonymousAllowed = $false
try {
    $services = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop } | Where-Object { $_.Status -eq 'Running' })
    $other = @($services | Where-Object { $_.Name -match 'ftp|filezilla|serv-u|globalscape|^NfsService$|^NfsServer$|^WDSServer$' -or $_.DisplayName -match 'ftp|filezilla|serv-u|globalscape' } | ForEach-Object { $_.Name })
    try {
        $pendingQuery = '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()'
        $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $network)
        $pendingQuery = $null
        foreach ($listener in (Invoke-CiipCommand { $network.GetActiveTcpListeners() })) {
            if ($listener.Port -in @(21, 2049)) { $other += "TCP $($listener.Port) 수신" }
        }
        foreach ($listener in (Invoke-CiipCommand { $network.GetActiveUdpListeners() })) {
            if ($listener.Port -eq 69) { $other += 'UDP 69 수신' }
        }
    } catch {
        if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
        $pendingQuery = $null
        $other += '수신 포트 확인 불가'
    }
    $ftpPorts = @()
    $portUnknown = $false
    if ('FTPSVC' -in $services.Name) {
        $manager = $null
        try {
            $dll = Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll'
            Invoke-CiipCommand { Add-Type -Path $dll -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
            $pendingQuery = 'New-Object -TypeName Microsoft.Web.Administration.ServerManager'
            $manager = New-Object -TypeName Microsoft.Web.Administration.ServerManager
            Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $manager)
            $pendingQuery = $null
            $sites = Read-CiipIisSites $manager
            $checked = 0
            foreach ($site in $sites) {
                try {
                    if (!$site.Name -or $null -eq $site.Bindings) { throw '바인딩 확인 불가' }
                    $protocols = @($site.Bindings | ForEach-Object { $_.Protocol })
                    if ($protocols -contains $null -or $protocols -contains '') { throw '프로토콜 확인 불가' }
                    if ($protocols -notcontains 'ftp') { continue }
                    $ftp = Invoke-CiipCommand { $site.GetChildElement('ftpServer') } -Fields ElementTagName
                    $state = Invoke-CiipCommand { $ftp['state'] }
                    $ftpFacts += "- $($site.Name) FTP 상태: $(if ($null -eq $state) { '확인 불가' } else { $state })"
                    # FTP 서비스가 실행 중이면 중지된 사이트도 설정대로 판정한다. 수신 포트는 시작된 사이트만 확인한다.
                    if ([string]$state -notin 'Started','1','Stopped','3') { $other += "$($site.Name) FTP 상태 확인 불가" }
                    foreach ($binding in $site.Bindings) {
                        if ($binding.Protocol -ne 'ftp' -or [string]$state -in 'Stopped','3') { continue }
                        if ($binding.BindingInformation -match '^.+:([0-9]{1,5}):[^:]*$' -and
                            [int]$Matches[1] -ge 1 -and [int]$Matches[1] -le 65535) {
                            $ftpPorts += [int]$Matches[1]
                        } else { $portUnknown = $true }
                    }
                    $auth = Invoke-CiipCommand { $ftp.GetChildElement('security').GetChildElement('authentication').GetChildElement('anonymousAuthentication') } -Fields ElementTagName
                    $attr = Invoke-CiipCommand { $auth.GetAttribute('enabled') } -Fields Value,IsInheritedFromDefaultValue
                    if ($attr.IsInheritedFromDefaultValue -isnot [bool]) { throw '상속 여부 확인 불가' }
                    if ($attr.IsInheritedFromDefaultValue) {
                        $defaults = Invoke-CiipCommand { $manager.SiteDefaults.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('authentication').GetChildElement('anonymousAuthentication') } -Fields ElementTagName
                        $enabled = Invoke-CiipCommand { $defaults['enabled'] }
                    } else { $enabled = $attr.Value }
                    if ($enabled -isnot [bool]) { throw '익명 인증 확인 불가' }
                    $ftpFacts += "- $($site.Name) FTP 익명 인증: $(if ($enabled) { '허용' } else { '차단' })"
                    $checked++
                    if ($enabled) { $anonymousAllowed = $true }
                } catch {
                    $siteLabel = if ($site.Name) { $site.Name } else { '(사이트 이름 확인 불가)' }
                    $ftpFacts += "- $siteLabel FTP 익명 인증: 확인 불가"
                    $other += "$siteLabel FTP 조회 미완료"
                }
            }
            if ($checked) {
                $other = @($other | Where-Object { $_ -ne 'FTPSVC' })
                if ($portUnknown) { $other += 'FTP 바인딩 포트 확인 불가' }
                try {
                    $service = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -Filter "Name='FTPSVC'" -ErrorAction Stop } -Fields Name,ProcessId)
                    $serviceId = if ($service.Count -eq 1) { $service[0].ProcessId }
                    $ftpFacts += "- FTPSVC PID: $(if ($null -ne $serviceId) { $serviceId } else { '확인 불가' })"
                    $listeners = @(Invoke-CiipCommand { Get-NetTCPConnection -State Listen -ErrorAction Stop } -Fields LocalPort,OwningProcess)
                    if ('TCP 21 수신' -in $other -or 21 -in $listeners.LocalPort) { $ftpPorts += 21 }
                    foreach ($port in ($ftpPorts | Sort-Object -Unique)) {
                        $owners = @($listeners | Where-Object { $_.LocalPort -eq $port } | ForEach-Object { $_.OwningProcess })
                        $matched = $owners.Count -gt 0 -and "$serviceId" -match '^[1-9][0-9]*$'
                        foreach ($owner in $owners) {
                            if ("$owner" -ne "$serviceId") { $matched = $false }
                        }
                        $shown = @($owners | ForEach-Object { if ($null -eq $_) { '확인 불가' } else { $_ } })
                        $ftpFacts += "- TCP $port 수신 PID: $(if ($shown.Count) { $shown -join ', ' } else { '확인 불가' })"
                        if (!$matched) { $other += "TCP $port 소유 확인 필요" }
                        elseif ($port -eq 21) { $other = @($other | Where-Object { $_ -ne 'TCP 21 수신' }) }
                    }
                } catch { $other += 'FTP 수신 PID 조회 실패' }
            }
        } catch {
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
            $ftpFacts += '- IIS FTP 익명 인증: 일부 또는 전체 확인 불가'
        } finally {
            if ($null -ne $manager) { $manager.Dispose() }
        }
    }
    $shares = @()
    $exceptions = @()
    $restricted = $null
    if ('LanmanServer' -in $services.Name) {
        $shares = @(Invoke-CiipCommand { Get-SmbShare -ErrorAction Stop } | Where-Object { $_.ShareType -eq 'FileSystemDirectory' })
        if ($shares.Count) {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop }
            $pendingQuery = '$key.GetValue(''RestrictNullSessAccess'')'
            $restricted = $key.GetValue('RestrictNullSessAccess')
            Add-CiipCommandResult -Display $pendingQuery -Value $restricted
            $pendingQuery = '$key.GetValue(''NullSessionShares'')'
            $names = $key.GetValue('NullSessionShares')
            Add-CiipCommandResult -Display $pendingQuery -Value $names
            $pendingQuery = $null
            if ($null -ne $names -and $names -isnot [string[]]) { throw 'NullSessionShares 형식을 확인하십시오.' }
            $exceptions = @($shares | Where-Object { $_.Name -in $names })
        }
    }
    $commandOutput = @(
        "- SMB 디스크 공유: $(if ($shares.Count) { $shares.Name -join ', ' } else { '없음' })"
        if ($shares.Count) { '- SMB 설정 경로: HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' }
        $ftpFacts
        "- RestrictNullSessAccess: $(if (!$shares.Count) { '해당 없음' } elseif ($null -eq $restricted) { '값 없음' } else { $restricted })"
        "- 익명 예외 공유: $(if ($exceptions.Count) { $exceptions.Name -join ', ' } else { '없음' })"
        "- 추가 확인 서비스: $(if ($other.Count) { $other -join ', ' } else { '없음' })"
    ) -join "`n"
    if ($exceptions.Count -and $restricted -is [int] -and $restricted -eq 1) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '현재 SMB 공유가 익명 세션 허용 예외로 설정되어 있습니다.'
    } elseif ($anonymousAllowed) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IIS FTP 사이트에서 익명 인증을 허용합니다.'
    } elseif (!$other.Count -and (!$shares.Count -or ($restricted -is [int] -and $restricted -eq 1))) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = if ($ftpFacts) { '확인한 IIS FTP 익명 인증이 차단되었고 SMB 익명 예외가 없습니다.' } else { '확인한 SMB 공유에 익명 세션 허용 예외가 없습니다.' }
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- 공유 서비스 설정: 확인 불가'
    if ($ftpFacts) { $commandOutput += "`n" + ($ftpFacts -join "`n") }
    if ($anonymousAllowed) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IIS FTP 사이트에서 익명 인증을 허용합니다.'
    }
}

# 2. lib를 통한 결과 저장
$purpose = "공유 익명 접속을 제한하여, 중요 정보의 불법 유출을 차단하기 함"
$threat = "공유 익명 접속이 허용되면 핵심 기밀 자료나 내부 정보의 불법 유출 위험이 존재함"
$criteria_good = "공유 서비스를 사용하지 않거나, 익명 인증 사용 안 함으로 설정된 경우"
$criteria_bad = "공유 서비스를 사용하거나, 익명 인증 사용함으로 설정된 경우"
$remediation = "공유 서비스를 사용하지 않는 경우 서비스 중지, 사용할 경우 익명 인증 사용 안 함 설정 적용"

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
