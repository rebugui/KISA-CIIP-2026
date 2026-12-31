# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : W-31
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : SNMP Access Control 설정
# @Description : SNMP 트래픽에 대한 Access Control 설정으로 내부 네트워크 공격 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-31"
$ITEM_NAME = "SNMP Access Control 설정"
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

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'SNMP 에이전트 상태와 유효한 허용 관리자 목록을 확인하세요.'
$commandExecuted = '실행 없음: SNMP 조회 전 중단'
$pendingQuery = $null
try {
    $agent = Invoke-CiipCommand { Get-Service -Name 'SNM[P]' -ErrorAction Stop }
    if (!$agent -or $agent.Status -eq 'Stopped') {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'SNMP 에이전트가 설치되지 않았거나 중지되어 있습니다.'
        $commandOutput = if ($agent) { '- SNMP 서비스 상태: 중지' } else { '- SNMP 서비스 상태: 미설치' }
    } elseif ($agent.Status -eq 'Running') {
        $key = $null
        $source = '그룹 정책'
        try {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\PermittedManagers' -ErrorAction Stop }
        } catch [System.Management.Automation.ItemNotFoundException] {
            $source = '로컬'
            try {
                $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers' -ErrorAction Stop }
            } catch [System.Management.Automation.ItemNotFoundException] {
                # No policy or local manager list is configured.
            }
        }
        $names = @()
        if ($null -ne $key) {
            $pendingQuery = '$key.GetValueNames()'
            $names = @($key.GetValueNames())
            Add-CiipCommandResult -Display $pendingQuery -Value $names
            $pendingQuery = $null
        }
        $managerFacts = @()
        $path = if ($source -eq '그룹 정책') { 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\PermittedManagers' } else { 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\PermittedManagers' }
        $valid = 0
        foreach ($name in $names) {
            $arg = ConvertTo-CiipArgument $name
            $pendingQuery = "`$key.GetValue($arg)"
            $value = $key.GetValue($name)
            Add-CiipCommandResult -Display $pendingQuery -Value $value
            $pendingQuery = $null
            $label = if ($name) { $name } else { '(값 이름 없음)' }
            $shown = if ($null -eq $value -or "$value" -eq '') { '값 없음' } else { $value }
            $before = $valid
            if (!$name -or $value -isnot [string] -or (Invoke-CiipCommand { $key.GetValueKind($name) } -Display "`$key.GetValueKind($arg)") -ne 'String') {
                $managerFacts += "- 허용 관리자 $label 설정: $shown (형식 확인 필요)"
                continue
            }
            $type = [uri]::CheckHostName($value)
            if ($type -eq 'IPv4') {
                $canonical = [System.Net.IPAddress]::Parse($value).ToString()
                if ($value -eq $canonical -and $value -notin '0.0.0.0','255.255.255.255') { $valid++ }
            } elseif ($type -eq 'Dns' -and $value -match '[A-Za-z]' -and
                      $value -match '^[A-Za-z0-9][A-Za-z0-9.-]*$') {
                $valid++
            }
            $managerFacts += "- 허용 관리자 $label 설정: $shown ($(if ($valid -gt $before) { '확인' } else { '확인 필요' }))"
        }
        $commandOutput = "- SNMP 서비스 상태: 실행 중`n- 설정 출처: $source`n- 설정 경로: $path`n- 허용 관리자 항목: $($names.Count)개"
        if ($managerFacts) { $commandOutput += "`n" + ($managerFacts -join "`n") }
        $commandOutput += "`n- 확인한 호스트: ${valid}개"
        if (!$names.Count -and $source -eq '로컬') {
            $finalResult = 'VULNERABLE'
            $status = '취약'
            $summary = '실행 중인 SNMP 에이전트에 허용 관리자가 지정되지 않았습니다.'
        } elseif ($valid -gt 0 -and $valid -eq $names.Count) {
            $finalResult = 'GOOD'
            $status = '양호'
            $summary = 'SNMP 패킷을 수락할 특정 호스트가 지정되어 있습니다.'
        }
    } else {
        $commandOutput = "- SNMP 서비스 상태: $($agent.Status)"
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- SNMP 서비스 또는 허용 관리자 목록: 확인 불가'
}

# Define guideline variables
$purpose = "SNMP 트래픽에 대한 Access Control 설정을 적용하여 내부 네트워크로부터의 악의적인 공격을 차단하기 위함"
$threat = "SNMPAccessControl 설정을 적용하지 않아 인증되지 않은 내부 서버로부터의 SNMP 트래픽을 차단하지 않을 경우, 장치 구성 변경, 라우팅 테이블 조작, 악의적인 TFTP 서버 구동 등의 SNMP 공격에 노출될 위험이 존재함"
$criteria_good = "SNMP 서비스를 사용하지 않거나 특정 호스트로부터 SNMP 패킷 받아들이기가 설정된 경우"
$criteria_bad = "모든 호스트로부터 SNMP 패킷 받아들이기가 설정된 경우"
$remediation = "불필요시 서비스 중지/사용 안 함, 사용 시 SNMP 패킷 수령 호스트 지정"

# Save results using lib
try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput = (@(Get-CiipServerSupplement $ITEM_ID) -join "`n") + "`n" + $commandOutput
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
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
