# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-53
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 이동식 미디어 포맷 및 꺼내기 허용
# @Description : 이동식 미디어 포맷 및 꺼내기 권한 제한으로 불법적인 매체 처리 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-53"
$ITEM_NAME = "이동식 미디어 포맷 및 꺼내기 허용"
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

# 1. Check removable media formatting and eject policy (AllocateDASD)
$commandExecuted = '실행 없음: 이동식 미디어 정책 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '이동식 미디어 정책의 문자열 값과 접근 권한을 확인하십시오.'
try {
    $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction Stop } -Fields Name,ValueCount
    $query = '$key.GetValue(''AllocateDASD'', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)'
    try {
        $value = $key.GetValue('AllocateDASD', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        Add-CiipCommandResult -Display $query -Value (Format-CiipValue $value)
    } catch {
        Add-CiipCommandResult -Display $query -Errors $_
        throw
    }
    $commandOutput = '- AllocateDASD: 확인 불가 (형식 또는 값 오류)'
    if ($null -eq $value) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '정책 미설정으로 기본값인 Administrators 제한이 적용됩니다.'
        $commandOutput = '- AllocateDASD: 미설정'
    } elseif ((Invoke-CiipCommand { $key.GetValueKind('AllocateDASD') }) -eq [Microsoft.Win32.RegistryValueKind]::String) {
        if ($value -ceq '0') {
            $finalResult = 'GOOD'
            $status = '양호'
            $summary = '이동식 미디어 포맷 및 꺼내기 권한이 Administrators로 제한됩니다.'
            $commandOutput = '- AllocateDASD: 0'
        } elseif ($value -cin '1','2') {
            $finalResult = 'VULNERABLE'
            $status = '취약'
            $summary = '이동식 미디어 포맷 및 꺼내기가 관리자 외 사용자에게 허용됩니다.'
            $commandOutput = "- AllocateDASD: $value"
        }
    }
} catch {
    $commandOutput = '- AllocateDASD: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "이동식 미디어의 NTFS 포맷 및 꺼내기가 허용되는 사용자를 관리 권한 자로 제한함으로써 관리 권한이 없는 사용자 및 비인가자에 의한 불법적인 이동식 미디어의 포맷 및 이동을 차단하기 위함"
$threat = "관리자 이외 사용자에게 해당 정책이 설정된 경우 비인가자에 의한 불법적인 매체 처리를 허용할 위험이 존재함"
$criteria_good = '''이동식 미디어 포맷 및 꺼내기 허용''정책이''Administrators''로 되어 있는 경우'
$criteria_bad = '''이동식 미디어 포맷 및 꺼내기 허용''정책이''Administrators''로 되어 있지 않은 경우'
$remediation = '''이동식 NTFS 미디어 꺼내기 허용''정책을''Administrators''로 설정'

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
