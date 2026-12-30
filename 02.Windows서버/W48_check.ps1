# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-48
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 로그온하지 않고 시스템 종료 허용
# @Description : 로그온하지 않고 시스템 종료 방지로 불법적인 시스템 종료 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-48"
$ITEM_NAME = "로그온하지 않고 시스템 종료 허용"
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

# 1. Check shutdown without logon setting
$policyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$commandExecuted = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $policyPath) -Name ShutdownWithoutLogon -ErrorAction Stop"
try {
    $policy = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $policyPath -Name ShutdownWithoutLogon -ErrorAction Stop } -Display $commandExecuted
    $shutdownWithoutLogon = $policy.ShutdownWithoutLogon
    if ($shutdownWithoutLogon -isnot [int] -or $shutdownWithoutLogon -notin @(0, 1)) {
        throw 'ShutdownWithoutLogon의 DWORD 0 또는 1을 확인하십시오.'
    }
    $commandOutput = "- ShutdownWithoutLogon: $shutdownWithoutLogon"

    # 0 = Disabled (GOOD), 1 = Enabled (VULNERABLE)
    if ($shutdownWithoutLogon -eq 0) {
        $finalResult = "GOOD"
        $summary = "'로그온하지않고시스템종료허용'이'사용안함'으로 설정됨"
        $status = "양호"
    } else {
        $finalResult = "VULNERABLE"
        $summary = "'로그온하지않고시스템종료허용'이'사용'으로 설정됨"
        $status = "취약"
    }


} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- ShutdownWithoutLogon: 확인 불가'
    # 레지스트리 값이나 키가 없는 것과 읽지 못한 것을 구분한다. 판정은 같다.
    if ($_.Exception -is [System.Management.Automation.PSArgumentException] -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
        $commandOutput = '- ShutdownWithoutLogon: 값 없음'
        $summary = "ShutdownWithoutLogon 값이 없습니다. 로컬 보안 정책에서 '시스템 종료: 로그온하지 않고 시스템 종료 허용' 정책의 적용 상태를 확인하세요."
    }
}

# 2. lib를 통한 결과 저장
$purpose = "시스템 로그온 화면의 종료 버튼을 비활성화함으로써 허가되지 않은 사용자를 통한 불법적인 시스템 종료를 방지하고자 함"
$threat = '로그온 화면에''시스템 종료''버튼이 활성화되어 있으면 로그인을 하지 않고도 불법적인 시스템 종료가 가능하여 정상적인 서비스 운영에 영향을 줌'
$criteria_good = '''로그온하지 않고 시스템 종료 허용''이''사용 안 함''으로 설정된 경우'
$criteria_bad = '''로그온하지 않고 시스템 종료 허용''이''사용''으로 설정된 경우'
$remediation = '''시스템 종료: 로그온하지 않고 시스템 종료''정책을''사용 안 함''설정'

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
