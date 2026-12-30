# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-56
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : SMB 세션 중단 관리 설정
# @Description : SMB 세션 타임아웃 설정으로 서비스 거부 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-56"
$ITEM_NAME = "SMB 세션 중단 관리 설정"
$SEVERITY = "중"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$policyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
$commandExecuted = '실행 없음: SMB 세션 정책 조회 전 중단'
$violations = @()
$unknown = $false
$missing = @()
$evidence = @()
foreach ($name in 'EnableForcedLogOff', 'AutoDisconnect') {
    try {
        $query = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $policyPath) -Name $(ConvertTo-CiipArgument $name) -ErrorAction Stop"
        $value = (Invoke-CiipCommand { Get-ItemProperty -LiteralPath $policyPath -Name $name -ErrorAction Stop } -Display $query).$name
        if ($value -isnot [int]) { throw 'DWORD 값 확인 필요' }
        if ($name -eq 'EnableForcedLogOff') {
            if ($value -notin @(0, 1)) { throw '정책값 범위 확인 필요' }
            if ($value -eq 0) { $violations += '시간 만료 시 연결 끊기 비활성' }
        } elseif ($value -lt 0 -or $value -gt 15) {
            $violations += '유휴 세션 자동 종료가 비활성 또는 15분 초과'
        }
        $evidence += "- ${name}: $value"
    } catch {
        $unknown = $true
        # 레지스트리 값이나 키가 없는 것과 읽지 못한 것을 구분한다. 판정은 같다.
        $absent = $_.Exception -is [System.Management.Automation.PSArgumentException] -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]
        if ($absent) { $missing += $name }
        $evidence += "- ${name}: $(if ($absent) { '값 없음' } else { '확인 불가' })"
    }
}
$commandOutput = $evidence -join "`n"
if ($violations.Count) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = $violations -join ', '
} elseif ($unknown) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = 'SMB 세션 정책의 유효한 설정값을 확인하십시오.'
    if ($missing.Count) { $summary = "$($missing -join ', ') 값이 없습니다. " + $summary }
} else {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '시간 만료 시 연결 끊기가 활성화되어 있고 유휴 시간 제한이 15분 이하입니다.'
}

# 2. lib를 통한 결과 저장
$purpose = "Session이 중단되기 전에 SMB(서버 메시지 블록) Session에서 보내야 하는 연속 유휴 시간을 결정하여 서비스 거부 공격 등에 악용되지 않도록하기 위함"
$threat = "SMB Session에서는 서버 리소스를 사용하며, NULL Session 수가 많으면 서버 속도가 느려지거나 서버에 오류를 발생시킬 수 있으므로 공격자는 이를 악용하여 SMB Session을 반복 설정하여 서버의 SMB 서비스가 느려지거나 응답하지 않게하여 서비스 거부 공격을 실행할 위험이 존재함"
$criteria_good = '''로그온 시간이 만료되면 클라이언트 연결 끊기''정책을''사용''으로,''세션 연결을 중단하기 전에 필요한 유휴 시간''정책을''15분''이하로 설정한 경우'
$criteria_bad = '''로그온 시간이 만료되면 클라이언트 연결 끊기'' 정책이 ''사용 안 함'' 또는 ''세션 연결을 중단하기 전에 필요한 유휴 시간''정책이''15분''초과로 설정한 경우'
$remediation = '''로그인 시간이 만료되면 클라이언트 연결 끊기''정책''사용''설정 ''세션 연결을 중단하기 전에 필요한 유휴 시간''정책''15분''이하로 설정'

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
