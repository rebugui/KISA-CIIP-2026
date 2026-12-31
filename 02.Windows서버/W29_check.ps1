# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : W-29
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 불필요한 SNMP 서비스 구동 점검
# @Description : 불필요한 SNMP 서비스 구동 여부 점검으로 시스템 정보 유출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-29"
$ITEM_NAME = "불필요한 SNMP 서비스 구동 점검"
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

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'SNMP 에이전트의 사용 목적과 설정된 커뮤니티를 확인하세요.'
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
        $source = '그룹 정책'
        try {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\ValidCommunities' -ErrorAction Stop } -Fields Name,ValueCount
        } catch [System.Management.Automation.ItemNotFoundException] {
            $source = '로컬'
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities' -ErrorAction Stop } -Fields Name,ValueCount
        }
        $pendingQuery = '$key.GetValueNames()'
        $names = @($key.GetValueNames() | Where-Object { $_ })
        Add-CiipCommandResult -Display $pendingQuery -Value $names
        $pendingQuery = $null
        $index = 0
        $enabled = 0
        $invalid = 0
        foreach ($name in $names) {
            $index++
            $pendingQuery = "`$key.GetValue($(ConvertTo-CiipArgument $name))"
            $right = $key.GetValue($name)
            if ($source -eq '그룹 정책') {
                if ($right -is [string] -and $right.Length) {
                    $enabled++
                    $shown = "$right (정책 문자열, 읽기 전용)"
                } else {
                    $invalid++
                    $shown = '(정책 문자열 확인 불가)'
                }
            } else {
                $shown = if ($right -is [int]) { $right } else { '(권한 형식 확인 불가)' }
                if ($right -is [int] -and $right -in 2,4,8,16) { $enabled++ }
            }
            Add-CiipCommandResult -Display $pendingQuery -Value $shown
            $pendingQuery = $null
        }
        $commandOutput = "- SNMP 서비스 상태: 실행 중`n- 설정 출처: $source`n- 커뮤니티 항목: $($names.Count)개"
        if ($source -eq '그룹 정책') {
            $commandOutput += "`n- 설정 경로: HKLM:\SOFTWARE\Policies\SNMP\Parameters\ValidCommunities"
            $commandOutput += "`n- 정책 문자열(읽기 전용): ${enabled}개`n- 정책 문자열 확인 불가: ${invalid}개"
        } else { $commandOutput += "`n- 설정 경로: HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities" }
        $commandOutput += "`n- 사용 권한이 설정된 항목: $($enabled)개"
        $summary = 'SNMP가 실행 중입니다. 승인된 모니터링 대상·사용 목적과 커뮤니티 설정을 운영 자료로 대조하세요.'
    } else {
        $commandOutput = "- SNMP 서비스 상태: $($agent.Status)"
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- SNMP 서비스 또는 커뮤니티 설정: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "취약한 SNMP 서비스를 비활성화하여 시스템의 주요 정보 유출 및 불법 수정을 방지하기 위함"
$threat = "취약한 SNMP 서비스를 사용하는 경우 서비스 거부 공격(DoS, DDoS), 버퍼오버플로우, 비인가 접속 등의 공격 위험이 존재함"
$criteria_good = "SNMP 서비스를 사용하지 않는 경우 또는 Community String을 설정하여 SNMP 서비스를 사용하는 경우"
$criteria_bad = "불필요하게 SNMP 서비스를 사용하는 경우"
$remediation = "불필요시 서비스 중지/사용 안 함"

foreach ($ciipTrapRoot in 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\TrapConfiguration',
                          'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\TrapConfiguration') {
    $ciipTrapLabel = if ($ciipTrapRoot -like '*\Policies\*') { '정책' } else { '로컬' }
    try {
        $ciipReceivers = @(Invoke-CiipCommand {
            foreach ($branch in (Get-ChildItem -LiteralPath $ciipTrapRoot -ErrorAction Stop)) {
                foreach ($slot in $branch.GetValueNames()) {
                    $address = $branch.GetValue($slot, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    "$(Format-CiipValue $branch.PSChildName) $(Format-CiipValue $slot)=$(Format-CiipValue $address)"
                }
            }
        } -Display "Get-ChildItem -LiteralPath '$ciipTrapRoot' -ErrorAction Stop | ForEach-Object { PSChildName, GetValueNames(), GetValue() }")
        $ciipTrapText = if ($ciipReceivers.Count) { $ciipReceivers -join ', ' } else { '없음' }
    } catch [System.Management.Automation.ItemNotFoundException] { $ciipTrapText = '없음' }
    catch { $ciipTrapText = '확인 불가' }
    $commandOutput = "- 참고 SNMP 트랩 커뮤니티와 수신 대상 ($ciipTrapLabel): $ciipTrapText`n" + $commandOutput
}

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
    -GuidelineRemediation $remediation

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
