

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : W-15
# @Category    : Windows Server
# @Platform    : Windows Server 2016, 2019, 2022
# @Severity    : 상
# @Title       : 사용자개인키사용시암호입력
# @Description : 사용자 개인키(인증서) 사용 시 암호 입력 요구 정책 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "W-15"
$ITEM_NAME = "사용자개인키사용시암호입력"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$path = 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography'
$commandExecuted = "Get-Item $path (ForceKeyProtection)"
try {
    $value = $null
    try {
        $key = Get-Item -LiteralPath $path -ErrorAction Stop
        $value = $key.GetValue('ForceKeyProtection')
    } catch [System.Management.Automation.ItemNotFoundException] {
        # An absent policy key leaves mandatory password prompting unconfigured.
    }
    if ($value -is [int] -and $value -eq 2) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '사용자 개인 키를 사용할 때마다 암호 입력을 요구하도록 설정했습니다.'
    } elseif ($null -eq $value -or ($value -is [int] -and $value -in 0,1)) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '사용자 개인 키를 사용할 때마다 암호 입력을 요구하는 정책이 적용되지 않았습니다.'
    } else {
        throw 'ForceKeyProtection의 DWORD 형식과 0~2 범위를 확인하십시오.'
    }
    $commandOutput = if ($null -eq $value) { 'ForceKeyProtection 미설정' } else { "ForceKeyProtection=$value" }
} catch {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '개인 키 보호 정책 조회 결과를 확인하십시오.'
    $commandOutput = "진단 실패: $_"
}

# 2. lib를 통한 결과 저장
$purpose = "디지털 인증서 소유자와 발급 기관 모두 컴퓨터, 저장 장치 또는 개인 키를 보관 사용하는 보호해야 함"
$threat = "사용자 개인 키 암호 입력을 사용하지 않을 경우, 공격자는 해당 키를 사용하여 네트워크 인프라에 액세스해 데이터 유출 등의 위험이 존재함"
$criteria_good = "사용자 개인 키를 사용할 때마다 암호 입력을 받는 경우"
$criteria_bad = "사용자 개인 키를 사용할 때마다 암호 입력을 받지 않는 경우"
$remediation = '''시스템 암호화: 컴퓨터에 저장된 사용자 키에 대해 강력한 키 보호 사용'' 정책을 ''키를 사용할 때마다 암호를 매번 입력해야 함''으로 적용'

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
