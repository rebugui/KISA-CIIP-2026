# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-50
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료
# @Description : 보안 감사 실패 시 시스템 종료 비활성화로 서비스 거부 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-50"
$ITEM_NAME = "보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료"
$SEVERITY = "상"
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

# 1. Check CrashOnAuditFail setting
$policyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$commandExecuted = "Get-ItemPropertyValue -LiteralPath $(ConvertTo-CiipArgument $policyPath) -Name CrashOnAuditFail -ErrorAction Stop"
try {
    $crashOnAuditFail = Invoke-CiipCommand { Get-ItemPropertyValue -LiteralPath $policyPath -Name CrashOnAuditFail -ErrorAction Stop } `
        -Display $commandExecuted
    if ($crashOnAuditFail -isnot [int] -or $crashOnAuditFail -notin @(0, 1, 2)) {
        throw 'CrashOnAuditFail 정책값의 형식 또는 범위를 확인하세요.'
    }
    $commandOutput = "- CrashOnAuditFail: $crashOnAuditFail"

    # 0 = Disabled (GOOD), 1 = Enabled (VULNERABLE), 2 = Enabled (VULNERABLE)
    if ($crashOnAuditFail -eq 0) {
        $finalResult = "GOOD"
        $summary = "'보안감사를로그할수없는경우즉시시스템종료' 정책이 '사용안함'으로 설정됨"
        $status = "양호"
    } else {
        $finalResult = "VULNERABLE"
        $summary = "'보안감사를로그할수없는경우즉시시스템종료' 정책이 '사용'으로 설정됨"
        $status = "취약"
    }


} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- CrashOnAuditFail: 확인 불가'
    # 레지스트리 값이나 키가 없는 것과 읽지 못한 것을 구분한다. 판정은 같다.
    if ($_.Exception -is [System.Management.Automation.PSArgumentException] -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
        $commandOutput = '- CrashOnAuditFail: 값 없음'
        $summary = "CrashOnAuditFail 값이 없습니다. 로컬 보안 정책에서 '감사: 보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료' 정책의 적용 상태를 확인하세요."
    }
}

# 2. lib를 통한 결과 저장
$purpose = "해당 정책을 비활성화함으로써 로그 용량 초과 등의 이유로 이벤트를 기록할 수 없는 경우, 해당 정책으로 인해 시스템이 비정상적으로 종료되는 것을 방지하기 위함"
$threat = "해당 정책이 활성화되어 있는 경우 악의적인 목적으로 시스템 종료를 유발하여 서비스 거부 공격에 악용될 수 있으며, 비정상적인 시스템 종료로 인해 시스템 및 데이터에 손상을 입힐 위험이 존재함"
$criteria_good = '''보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료''정책이''사용 안 함''으로 되어 있는 경우'
$criteria_bad = '''보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료''정책이''사용''으로 되어 있는 경우'
$remediation = '''보안 감사를 로그 할 수 없는 경우 즉시 시스템 종료''정책을''사용 안 함''으로 설정'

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
