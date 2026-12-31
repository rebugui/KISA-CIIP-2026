# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-36
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 원격 터미널 접속 타임아웃 설정
# @Description : 원격 터미널 접속 Timeout 설정으로 비인가자의 불필요한 접근 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-36"
$ITEM_NAME = "원격 터미널 접속 타임아웃 설정"
$SEVERITY = "중"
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
Write-Host ""

# Windows reports effective listener limits in milliseconds. Computer policy takes precedence over user policy.
$namespace = 'root\cimv2\TerminalServices'
$policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$command = '실행 없음: 원격 접속 설정 조회 전 중단'
$evidence = [System.Collections.Generic.List[string]]::new()
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '원격 접속 사용 여부와 각 RDP 수신기의 실효 유휴 시간 제한 및 사용자별 정책을 확인하세요.'

try {
    $nsArg = ConvertTo-CiipArgument $namespace
    $service = @(Invoke-CiipCommand { Get-CimInstance -Namespace $namespace -ClassName Win32_TerminalServiceSetting -ErrorAction Stop } `
        -Display "Get-CimInstance -Namespace $nsArg -ClassName Win32_TerminalServiceSetting -ErrorAction Stop" -Fields AllowTSConnections)
    if ($service.Count -ne 1) { throw '원격 접속 구성 하나를 식별할 수 없습니다.' }
    $allow = $service[0].AllowTSConnections
    $evidence.Add("- AllowTSConnections: $(if ($null -eq $allow) { '확인 불가' } else { $allow })")
    if ($null -eq $allow -or $allow -notin 0,1) { throw '원격 접속 허용 여부 미확인' }
    if ($allow -eq 0) {
        $active = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_LogonSession -Filter 'LogonType=10 OR LogonType=12' -ErrorAction Stop } -Fields LogonType)
        $evidence.Add("- 원격 대화형 로그온 수: $($active.Count)")
        if (!$active.Count) {
            $finalResult = 'N/A'
            $status = 'N/A'
            $summary = '새 원격 데스크톱 연결을 허용하지 않으며 확인된 원격 대화형 로그온이 없습니다.'
        }
    } else {
        $policy = $null
        try {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath $policyPath -ErrorAction Stop } `
                -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $policyPath) -ErrorAction Stop"
            if ('MaxIdleTime' -in (Invoke-CiipCommand { $key.GetValueNames() })) {
                $kind = Invoke-CiipCommand { $key.GetValueKind('MaxIdleTime') }
                if ($kind -ne 'DWord') { throw "MaxIdleTime 자료형=$kind (DWORD 필요)" }
                $policy = [long](Invoke-CiipCommand { $key.GetValue('MaxIdleTime') }) -band [long]4294967295
                $evidence.Add("- HKLM MaxIdleTime: $policy ms (DWORD)")
            } else { $evidence.Add('- HKLM MaxIdleTime: 값 없음') }
        } catch [System.Management.Automation.ItemNotFoundException] {
            $evidence.Add('- HKLM MaxIdleTime: 정책 키 없음')
        }
        $inventory = @(Invoke-CiipCommand { Get-CimInstance -Namespace $namespace -ClassName Win32_TSGeneralSetting -ErrorAction Stop } `
            -Display "Get-CimInstance -Namespace $nsArg -ClassName Win32_TSGeneralSetting -ErrorAction Stop" -Fields TerminalName,TerminalProtocol)
        $settings = @(Invoke-CiipCommand { Get-CimInstance -Namespace $namespace -ClassName Win32_TSSessionSetting -ErrorAction Stop } `
            -Display "Get-CimInstance -Namespace $nsArg -ClassName Win32_TSSessionSetting -ErrorAction Stop" `
            -Fields TerminalName,IdleSessionLimit,TimeLimitPolicy,PolicySourceIdleSessionLimit)
        $listeners = @($inventory | Where-Object { $_.TerminalName -ne 'Console' -and $_.TerminalProtocol -match '\bRDP\b' })
        $unidentified = @($inventory | Where-Object { $_.TerminalName -ne 'Console' -and !$_.TerminalProtocol })
        $unknown = !$listeners.Count -or $unidentified.Count -gt 0
        $unsafe = $false
        $evidence.Add("- RDP 수신기 수: $($listeners.Count)")
        $evidence.Add("- 프로토콜 미확인 수: $($unidentified.Count)")
        foreach ($entry in $unidentified) {
            $evidence.Add("- 프로토콜 미확인 수신기: $(if ($entry.TerminalName) { Format-CiipValue $entry.TerminalName } else { '이름 확인 불가' })")
        }
        foreach ($listener in $listeners) {
            $name = [string]$listener.TerminalName
            $rows = @($settings | Where-Object { $_.TerminalName -eq $name })
            if (!$name -or $rows.Count -ne 1) {
                $unknown = $true
                $evidence.Add("- 수신기 [$name] 유효 설정 수: $($rows.Count)")
                continue
            }
            $idle = $rows[0].IdleSessionLimit
            $source = $rows[0].PolicySourceIdleSessionLimit
            $mode = $rows[0].TimeLimitPolicy
            $evidence.Add("- $name IdleSessionLimit: $(if ($null -eq $idle) { '확인 불가' } else { "$idle ms" })")
            $evidence.Add("- $name TimeLimitPolicy: $(if ($null -eq $mode) { '확인 불가' } else { $mode })")
            $evidence.Add("- $name PolicySourceIdleSessionLimit: $(if ($null -eq $source) { '확인 불가' } else { $source })")
            if (($idle -isnot [uint32] -and $idle -isnot [int32]) -or $idle -lt 0 -or
                $null -eq $mode -or $mode -notin 0,1 -or $null -eq $source -or $source -notin 0,1,2) {
                $unknown = $true
                continue
            }
            if ($null -ne $policy) {
                if ($idle -ne $policy -or ($source -ne 1 -and $mode -ne 1)) { $unknown = $true; continue }
            } elseif ($mode -ne 1 -or $source -eq 1) {
                $unknown = $true
                continue
            }
            if ($idle -eq 0 -or $idle -gt 1800000) { $unsafe = $true }
        }
        if ($unsafe) {
            $finalResult = 'VULNERABLE'
            $status = '취약'
            $summary = '원격 접속을 허용하며 유휴 제한이 무제한(0) 또는 30분을 초과하는 RDP 수신기가 있습니다.'
        } elseif (!$unknown) {
            $finalResult = 'GOOD'
            $status = '양호'
            $summary = '원격 접속을 허용하는 RDP 수신기의 실효 유휴 제한이 모두 30분 이하입니다.'
        }
    }
} catch { $evidence.Add('- 원격 접속 또는 유휴 제한 설정: 확인 불가') }
$out = $evidence -join "`n"

# TermService 중지 확인 시 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
$rdpState = $null
try {
    $rdp = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop } -Fields State,StartMode)
    if ($rdp.Count -eq 1) {
        $rdpState = [string]$rdp[0].State
        $rdpEvidence = "- TermService 상태: $rdpState`n- TermService 시작 방식: $($rdp[0].StartMode)"
    } else {
        $rdpEvidence = "- TermService 상태: 확인 불가 (조회 $($rdp.Count)건)"
    }
} catch { $rdpEvidence = '- TermService 상태: 확인 불가' }
if ($rdpState -eq 'Stopped') {
    $finalResult = 'N/A'
    $status = 'N/A'
    $summary = '원격 데스크톱 서비스(TermService)가 중지되어 있어 해당 없음입니다.'
} elseif ($rdpState -ne 'Running') {
    $rdpEvidence += "`n- 설정 점검 결과(참고): $status"
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '원격 데스크톱 서비스(TermService)의 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요.'
}
$out = "$out`n$rdpEvidence"

# Define guideline variables
$purpose = "조직에서 부득이 원격 터미널 접속을 허용해야할 경우, 원격 터미널 접속 후 일정 시간 동안 이벤트가 발생하지 않은 호스트의 접속을 차단하여 비인가자의 불필요한 접근을 차단하고 정보의 노출을 방지하기 위함"
$threat = "접속 Timeout 값이 설정되지 않으면 유휴 시간 내 비인가자의 시스템 접근으로 인해 불필요한 내부 정보의 노출 위험이 존재함"
$criteria_good = "원격 제어 시 Timeout 제어 설정을 30분 이하로 설정한 경우"
$criteria_bad = "원격 제어 시 Timeout 제어 설정을 적용하지 않거나 30분 초과로 설정한 경우"
$remediation = "Timeout 제어 설정 적용"

# Save results using lib
try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $out += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
} catch { $out += "`n- 참고 추가 조회: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted $command `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
