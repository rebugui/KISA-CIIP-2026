

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-12
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 중
# @Title       : Windows 자동 로그인 점검
# @Description : Windows 자동 로그인 기능이 비활성화되어 있는지 점검하여 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-12"
$ITEM_NAME = "Windows 자동 로그인 점검"
$SEVERITY = "중"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check AutoAdminLogon registry value
$commandExecuted = '실행 없음: 자동 로그인 설정 조회 전 중단'
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "AutoAdminLogon 값의 형식과 내용을 확인하십시오."
try {
    $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop } -Fields Name,ValueCount
    $query = '$key.GetValue(''AutoAdminLogon'', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)'
    try {
        $value = $key.GetValue('AutoAdminLogon', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        Add-CiipCommandResult -Display $query -Value (Format-CiipValue $value)
    } catch {
        Add-CiipCommandResult -Display $query -Errors $_
        throw
    }
    $commandOutput = '- AutoAdminLogon: 확인 불가 (형식 또는 값 오류)'
    if ($null -eq $value -or ($value -is [string] -and $value -ceq '0')) {
        $finalResult = "GOOD"
        $status = "양호"
        $summary = "AutoAdminLogon 값이 없거나 0으로 설정됨"
        $commandOutput = if ($null -eq $value) { '- AutoAdminLogon: 값 없음' } else { '- AutoAdminLogon: 0' }
    } elseif ($value -is [string] -and $value -ceq '1') {
        $finalResult = "VULNERABLE"
        $status = "취약"
        $summary = "AutoAdminLogon 값이 1로 설정됨"
        $commandOutput = '- AutoAdminLogon: 1'
    }
} catch {
    $summary = "Winlogon 키 조회 실패: 수동 확인 필요"
    $commandOutput = '- AutoAdminLogon: 확인 불가 (조회 실패)'
}

# 2. Define guideline variables
$purpose = 'Windows 자동 로그인이 비활성화되어 있는지 점검하여 비인가자의 로그인을 방지하고자하기 위함'
$threat = 'Windows 자동 로그인이 활성화되어 있을 때 비인가자가 별도의 로그인 과정을 거치지 않고 계정에 자동으로 로그인할 수 있는 위험이 존재함'
$criteria_good = 'Windows 자동 로그인이 비활성화된 경우'
$criteria_bad = 'Windows 자동 로그인이 활성화된 경우'
$remediation = 'Windows 자동 로그인 비활성화 설정'

# 3. Save results using Save-DualResult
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

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
