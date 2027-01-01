# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-07
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : root 권한으로 서비스 구동 제한
# @Description : 과도한 권한 부여 방지 및 최소 권한 원칙 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-07"
$ITEM_NAME = "root 권한으로 서비스 구동 제한"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = 'root 권한을 제한적으로 사용함으로써 시스템의 손상, 데이터의 유출 및 변조 등을 차단하여 보안 위협을 방지하기 위함'
$threat = 'root 권한으로 서비스를 구동할 경우 시스템 손상, 데이터 유출 및 변조, 감사 및 추적의 어려움 등으로 인해 서비스 공격의 표적이 될 위험이 존재함'
$criteria_good = 'DBMS가 root 계정 또는 root 권한이 아닌 별도의 계정 및 권한으로 구동되고 있는 경우'
$criteria_bad = 'DBMS가 root 계정 또는 root 권한으로 구동되고 있는 경우'
$remediation = 'DBMS 구동 계정 변경'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진과 프로세스 계정 권한을 확인하세요."
$command_result = ""
$commandExecuted = ''

$literalAddress = $null
$isLiteralAddress = [Net.IPAddress]::TryParse($env:DB_HOST, [ref]$literalAddress)
if (!(Test-CiipMssqlLocalEvidenceTarget) -and !$isLiteralAddress) {
    $diagnosis_result = 'MANUAL'
    $status = '수동진단'
    $inspection_summary = '대상 SQL Server의 Windows 호스트에서 이 항목을 실행하세요.'
    $command_result = '- Windows 호스트: 원격 대상'
    $commandExecuted = '실행 없음: 원격 대상의 Windows 호스트에서 확인 필요'
} else {
    try {
        $services = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -ErrorAction Stop } -Fields Name,State,ProcessId | Where-Object {
            $_.State -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
        })
        if ($env:DB_HOST -or $env:DB_PORT) {
            $inspection_summary = '지정한 주소와 포트에서 수신하는 SQL Server 서비스의 PID와 실행 계정을 확인하세요.'
            $target = Get-CiipMssqlTarget
            $addresses = if ($isLiteralAddress) { @($literalAddress) } else {
                $query = '[Net.Dns]::GetHostAddresses(' + (ConvertTo-CiipArgument $target.Name) + ')'
                try {
                    $resolved = [Net.Dns]::GetHostAddresses($target.Name)
                    Add-CiipCommandResult -Display $query -Value @($resolved | ForEach-Object { $_.ToString() })
                    @($resolved)
                } catch {
                    Add-CiipCommandResult -Display $query -Errors $_
                    throw
                }
            }
            if (!$addresses.Count) { throw '대상 IP 미확인' }
            $query = "Get-NetTCPConnection -State Listen -LocalPort $([int]$target.Port) -ErrorAction Stop"
            $bindings = @(Invoke-CiipCommand { Get-NetTCPConnection -State Listen -LocalPort ([int]$target.Port) -ErrorAction Stop } -Display $query -Fields LocalAddress,LocalPort,OwningProcess)
            $owners = @(
                foreach ($candidateAddress in $addresses) {
                    $address = if ($candidateAddress.IsIPv4MappedToIPv6) { $candidateAddress.MapToIPv4() } else { $candidateAddress }
                    if (![Net.IPAddress]::IsLoopback($address) -and
                        !(Invoke-CiipCommand { Get-NetIPAddress -IPAddress $address.ToString() -ErrorAction Stop } -Display "Get-NetIPAddress -IPAddress '$address' -ErrorAction Stop" -Fields IPAddress)) { throw '로컬 주소 미확인' }
                    $ipv4 = $address.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork
                    $wildcard = if ($ipv4) { [Net.IPAddress]::Any } else { [Net.IPAddress]::IPv6Any }
                    $matched = $false
                    foreach ($binding in $bindings) {
                        if ($binding.LocalPort -ne [int]$target.Port) { continue }
                        $local = [Net.IPAddress]::Parse($binding.LocalAddress)
                        if ($local.IsIPv4MappedToIPv6) { $local = $local.MapToIPv4() }
                        if ($local.Equals($address) -or $local.Equals($wildcard)) {
                            $matched = $true
                            [uint32]$binding.OwningProcess
                        } elseif ($ipv4 -and $local.Equals([Net.IPAddress]::IPv6Any)) {
                            # Windows can also deliver IPv4 traffic to a dual-stack listener.
                            [uint32]$binding.OwningProcess
                        }
                    }
                    if (!$matched) { throw '대상 주소에 대응하는 수신 포트를 확인할 수 없습니다.' }
                }
            )
            $unique = @($owners | Sort-Object -Unique)
            if ($unique.Count -ne 1 -or !$unique[0]) { throw '리스너 소유 PID 미확인' }
            $services = @($services | Where-Object { $_.ProcessId -eq $unique[0] })
            if ($services.Count -ne 1) { throw '리스너와 일치하는 SQL Server 서비스를 확인할 수 없습니다.' }
        }
        if ($services.Count -gt 0) {
            $checked = $system = 0
            $systemServices = @()
            $unknownServices = @()
            foreach ($service in $services) {
                $processId = $null
                $ownerChecked = $false
                try {
                    $processId = [uint32]$service.ProcessId
                    if ($processId -eq 0) { continue }
                    $query = "Get-CimInstance -ClassName Win32_Process -Filter 'ProcessId = $processId' -ErrorAction Stop"
                    $processes = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $processId" -ErrorAction Stop } -Display $query -Fields Name,ProcessId)
                    if ($processes.Count -ne 1 -or $processes[0].Name -ine 'sqlservr.exe' -or
                        $processes[0].ProcessId -ne $processId) { continue }
                    $owner = Invoke-CiipCommand { Invoke-CimMethod -InputObject $processes[0] -MethodName GetOwnerSid -ErrorAction Stop } -Fields ReturnValue,Sid
                    if ("$($owner.ReturnValue)" -cne '0' -or $owner.Sid -cnotmatch '\AS-[0-9]+(?:-[0-9]+)+\z') { continue }
                    $checked++
                    $ownerChecked = $true
                    if ($owner.Sid -ceq 'S-1-5-18') {
                        $system++
                        $systemServices += "- LocalSystem 서비스: $($service.Name) (PID $processId)"
                    }
                }
                catch {
                    continue
                }
                finally {
                    if (!$ownerChecked) {
                        $pidText = if ($processId) { $processId } else { '확인 불가' }
                        $unknownServices += "- 계정 미확인 서비스: $($service.Name) (PID $pidText)"
                    }
                }
            }
            $unknown = $services.Count - $checked
            $command_result = "- 실행 엔진: $($services.Count)개`n- 프로세스 계정 확인: ${checked}개`n- LocalSystem: ${system}개`n- 추가 확인: ${unknown}개"
            if ($system -gt 0) {
                $command_result += "`n" + ($systemServices -join "`n")
                $diagnosis_result = "VULNERABLE"
                $status = "취약"
                $inspection_summary = "LocalSystem으로 실행 중인 SQL Server 엔진 프로세스를 확인했습니다."
            }
            elseif ($unknown -eq 0) {
                $inspection_summary = "실행 계정의 관리자 그룹 소속과 서비스에 실제 부여된 권한을 확인하세요."
            }
            else {
                $inspection_summary = "프로세스 계정을 확인할 수 없는 SQL Server 엔진의 실행 계정과 권한을 확인하세요."
            }
            if ($unknownServices.Count) { $command_result += "`n" + ($unknownServices -join "`n") }
        }
    }
    catch {
        if (!$env:DB_HOST -and !$env:DB_PORT) {
            $inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진을 조회할 수 없습니다."
        }
    }
}

Save-CiipMssqlResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $diagnosis_result `
    -InspectionSummary $inspection_summary `
    -CommandResult $command_result `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($diagnosis_result)"

exit 0
