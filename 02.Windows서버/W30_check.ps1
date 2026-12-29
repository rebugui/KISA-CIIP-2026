# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-30
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : SNMP Community String 복잡성 설정
# @Description : SNMP Community String 복잡성 설정으로 무단 SNMP 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-30"
$ITEM_NAME = "SNMP Community String 복잡성 설정"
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
$summary = '실행 중인 SNMP 에이전트의 유효 커뮤니티 설정을 확인하십시오.'
$commandExecuted = '실행 없음: SNMP 조회 전 중단'
$pendingQuery = $null
try {
    $agent = Invoke-CiipCommand { Get-Service -Name 'SNM[P]' -ErrorAction Stop }
    $commandOutput = "- SNMP 서비스 상태: $(if ($agent.Status) { $agent.Status } else { '확인 불가' })"
    if (!$agent -or $agent.Status -eq 'Stopped') {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'SNMP 에이전트가 설치되지 않았거나 중지되었습니다.'
        $commandOutput = if ($agent) { '- SNMP 서비스 상태: 중지' } else { '- SNMP 서비스 상태: 미설치' }
    } elseif ($agent.Status -eq 'Running') {
        $policy = $null
        try {
            $policy = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SOFTWARE\Policies\SNMP\Parameters\ValidCommunities' -ErrorAction Stop } -Fields Name,ValueCount
        } catch [System.Management.Automation.ItemNotFoundException] {
            # Without a configured group policy the agent uses the local list.
        }
        if ($null -ne $policy) {
            $commandOutput = "- SNMP 서비스 상태: 실행 중`n- 그룹 정책 커뮤니티: 구성됨`n- 유효 목록: 확인 불가"
        } else {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities' -ErrorAction Stop } -Fields Name,ValueCount
            $pendingQuery = '$key.GetValueNames()'
            $names = @($key.GetValueNames() | Where-Object { $_ })
            Add-CiipCommandResult -Display $pendingQuery -Value "(커뮤니티 이름 $($names.Count)개 생략)"
            $pendingQuery = $null
            $index = 0
            $communityFacts = @()
            $defaults = 0
            $unverified = 0
            foreach ($name in $names) {
                $index++
                $pendingQuery = "`$key.GetValue((커뮤니티 $index))"
                $right = $key.GetValue($name)
                $shown = if ($right -is [int]) { $right } else { '확인 불가' }
                Add-CiipCommandResult -Display $pendingQuery -Value $shown
                $pendingQuery = $null
                $label = if ('public'.Equals($name)) { '기본값 public' } elseif ('private'.Equals($name)) { '기본값 private' } else { '기본값 아님' }
                $communityFacts += "- 커뮤니티 $($index): $label, 권한 $shown"
                if ($right -isnot [int] -or $right -notin 2,4,8,16) { $unverified++; continue }
                if ($name -cin 'public','private') { $defaults++ }
            }
            $commandOutput = (@(
                '- SNMP 서비스 상태: 실행 중'
                "- 구성 수: $($names.Count)"
                "- 사용 권한이 확인된 기본값 수: $defaults"
                "- 권한 미확인 수: $unverified"
            ) + $communityFacts) -join "`n"
            if ($defaults) {
                $finalResult = 'VULNERABLE'
                $status = '취약'
                $summary = '활성 SNMP 서비스에 가이드 지정 기본 커뮤니티가 있습니다.'
            } elseif ($names.Count -and !$unverified) {
                $finalResult = 'GOOD'
                $status = '양호'
                $summary = '확인한 SNMP 커뮤니티 목록에 가이드 지정 기본값이 없습니다.'
            }
        }
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- SNMP 서비스 또는 정책: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "SNMP에서 일종의 비밀번호로 사용하는 Community String을 유추할 수 없는 복잡한 값으로 변경하여 불필요한 시스템 정보 노출을 차단하기 위함"
$threat = "Community String을 변경하지 않고 public, private 등 기본 설정 값으로 사용하는 경우, 기본 Com munityString 값을 통한 시스템의 주요 정보 및 설정 상태가 비인가자에게 노출될 수 있는 위험이 존재함"
$criteria_good = "SNMP 서비스를 사용하지 않거나 CommunityString이 public, private이 아닌 경우"
$criteria_bad = "SNMP 서비스를 사용하며,Community String이 public, private인 경우"
$remediation = "불필요시 서비스 중지/ 사용 안 함, 사용 시 기본 CommunityString 변경"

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
