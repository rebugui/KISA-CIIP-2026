# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-55
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 사용자가 프린터 드라이버를 설치할 수 없게 함
# @Description : 프린터 드라이버 설치 제한으로 의도하지 않은 시스템 손상 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-55"
$ITEM_NAME = "사용자가 프린터 드라이버를 설치할 수 없게 함"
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

$policyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'
$commandExecuted = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $policyPath) -Name AddPrinterDrivers -ErrorAction Stop"
try {
    $policy = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $policyPath -Name AddPrinterDrivers -ErrorAction Stop } -Display $commandExecuted
    $value = $policy.AddPrinterDrivers
    if ($value -isnot [int] -or $value -notin @(0, 1)) {
        throw 'AddPrinterDrivers의 DWORD 0 또는 1을 확인하십시오.'
    }
    $commandOutput = "- AddPrinterDrivers: $value"
    if ($value -eq 1) {
        $finalResult = 'GOOD'
        $summary = '공유 프린터 연결 시 일반 사용자의 드라이버 설치를 제한하는 정책이 사용 상태입니다.'
        $status = '양호'
    } else {
        $finalResult = 'VULNERABLE'
        $summary = '공유 프린터 연결 시 드라이버 설치를 제한하는 정책이 사용 안 함 상태입니다.'
        $status = '취약'
    }
} catch {
    $finalResult = 'MANUAL'
    $summary = '프린터 드라이버 설치 제한 정책값을 확인하십시오.'
    $status = '수동진단'
    $commandOutput = '- AddPrinterDrivers: 확인 불가'
    # 레지스트리 값이나 키가 없는 것과 읽지 못한 것을 구분한다. 판정은 같다.
    if ($_.Exception -is [System.Management.Automation.PSArgumentException] -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]) {
        $commandOutput = '- AddPrinterDrivers: 값 없음'
        $summary = "AddPrinterDrivers 값이 없습니다. 로컬 보안 정책에서 '장치: 사용자가 프린터 드라이버를 설치할 수 없게 함' 정책의 적용 상태를 확인하세요."
    }
}

# 2. lib를 통한 결과 저장
$purpose = "일반 사용자를 통한 프린터 드라이버 설치를 차단하여 의도하지 않은 시스템 손상을 방지하기 위함"
$threat = "서버에 프린터 드라이버를 설치하는 경우 악의적인 사용자가 고의로 잘못된 프린터 드라이버를 설치하여 컴퓨터를 손상할 수 있으며, 프린터 드라이버로 위장한 악성 코드를 설치할 위험이 존재함"
$criteria_good = '''사용자가 프린터 드라이버를 설치할 수 없게 함''정책이''사용''인 경우'
$criteria_bad = '''사용자가 프린터 드라이버를 설치할 수 없게 함''정책이''사용 안 함''인 경우'
$remediation = '''사용자가 프린터 드라이버를 설치할 수 없게 함''정책을''사용''으로 설정'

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
