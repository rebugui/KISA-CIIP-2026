# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-51
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : SAM 계정과 공유의 익명 열거 허용 안 함
# @Description : SAM 계정 익명 열거 금지로 악의적인 계정 정보 탈취 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-51"
$ITEM_NAME = "SAM 계정과 공유의 익명 열거 허용 안 함"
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

$policyPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$commandExecuted = '실행 없음: 익명 열거 정책 조회 전 중단'
$evidence = @()
$disabled = $false
$unknown = $false
$missing = $false
foreach ($name in 'RestrictAnonymous', 'RestrictAnonymousSAM') {
    try {
        $value = (Invoke-CiipCommand { Get-ItemProperty -LiteralPath $policyPath -Name $name -ErrorAction Stop } `
            -Display "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $policyPath) -Name $(ConvertTo-CiipArgument $name) -ErrorAction Stop").$name
        if ($value -isnot [int] -or $value -notin @(0, 1)) {
            throw 'DWORD 0 또는 1인지 확인 필요'
        }
        $evidence += "- $($name): $value"
        # 판단기준의 정책은 RestrictAnonymous이며 SAM 값은 참고로만 기록한다.
        if ($value -eq 0 -and $name -eq 'RestrictAnonymous') { $disabled = $true }
    } catch {
        # 레지스트리 값이나 키가 없는 것과 읽지 못한 것을 구분한다. 판정은 같다.
        $absent = $_.Exception -is [System.Management.Automation.PSArgumentException] -or $_.Exception -is [System.Management.Automation.ItemNotFoundException]
        if ($name -eq 'RestrictAnonymous') { $unknown = $true; $missing = $absent }
        $evidence += "- $($name): $(if ($absent) { '값 없음' } else { '확인 불가' })"
    }
}
$commandOutput = $evidence -join "`n"
if ($disabled) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = 'SAM 계정과 공유의 익명 열거 허용 안 함 정책이 사용 안 함입니다.'
} elseif ($unknown) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '익명 열거 금지 정책의 사용 여부를 확인할 수 없습니다.'
    if ($missing) { $summary = "RestrictAnonymous 값이 없습니다. 로컬 보안 정책에서 '네트워크 액세스: SAM 계정과 공유의 익명 열거 허용 안 함' 정책의 적용 상태를 확인하세요." }
} else {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = 'SAM 계정과 공유의 익명 열거 허용 안 함 정책이 사용입니다.'
}

# 2. lib를 통한 결과 저장
$purpose = "익명 사용자에 의한 악의적인 계정 정보 탈취를 방지하기 위함"
$threat = "Windows에서는 익명의 사용자가 도메인 계정(사용자, 컴퓨터 및 그룹)과 네트워크 공유 이름의 열거 작업을 수행할 수 있으므로 SAM(보안 계정 관리자) 계정과 공유의 익명 열거가 허용될 경우 악의적인 사용자가 계정 이름 목록을 확인하고 이 정보를 사용하여 암호를 추측하거나 사회 공학적 공격 기법을 수행할 위험이 존재함"
$criteria_good = '''SAM 계정과 공유의 익명 열거 허용 안 함''이''사용''으로 설정된 경우'
$criteria_bad = '''SAM 계정과 공유의 익명 열거 허용 안 함''이''사용 안 함''으로 설정된 경우'
$remediation = "레지스트리 값 또는, 로컬 보안 정책 설정"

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
