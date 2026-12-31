# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-52
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : Autologon 기능 제어
# @Description : 자동 로그온 기능 비활성화로 시스템 계정 정보 노출 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-52"
$ITEM_NAME = "Autologon 기능 제어"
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

# 1. Check AutoAdminLogon registry value
$commandExecuted = '실행 없음: 자동 로그온 조회 전 중단'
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
    $commandOutput = '- AutoAdminLogon: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "Autologon 기능을 사용하지 않도록 설정하여 시스템 계정 정보 노출을 차단하기 위함"
$threat = "Autologon 기능을 사용하면 침입자가 해킹 도구를 이용하여 레지스트리에 저장된 로그인 계정 및 비밀번호 정보 유출 위험이 존재함"
$criteria_good = "AutoAdminLogon 값이 없거나 0으로 설정된 경우"
$criteria_bad = "AutoAdminLogon 값이 1로 설정된 경우"
$remediation = "해당 레지스트리 값이 존재하는 경우 0으로 설정"

try {
    $ciipStored = Invoke-CiipCommand { $key.GetValue('DefaultPassword', $null) }
    $commandOutput += "`n- 참고 DefaultPassword: $(if ($null -eq $ciipStored) { '없음' } else { Format-CiipValue $ciipStored })"
} catch { $commandOutput += "`n- 참고 DefaultPassword: 확인 불가" }

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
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
