# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-59
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : LAN Manager 인증 수준
# @Description : LAN Manager 인증 수준 설정으로 안전한 인증 프로토콜 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-59"
$ITEM_NAME = "LAN Manager 인증 수준"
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

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '적용 중인 보안 정책에서 LAN Manager 인증 수준과 이 서버 역할에 적용되는 기본값을 대조하세요.'
$commandExecuted = '실행 없음: LAN Manager 인증 수준 조회 전 중단'
try {
    $policy = Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop } -Fields LmCompatibilityLevel
    $level = $policy.LmCompatibilityLevel
    if ($null -ne $policy -and !$policy.PSObject.Properties['LmCompatibilityLevel']) {
        $commandOutput = '- LmCompatibilityLevel: 미설정'
    } elseif ($level -is [int] -and $level -in 0,1,2,3,4,5) {
        $commandOutput = "- LmCompatibilityLevel: $level"
        if ($level -ge 3) {
            $finalResult = 'GOOD'
            $status = '양호'
            $summary = 'NTLMv2 응답만 보내도록 설정되어 있습니다.'
        } else {
            $finalResult = 'VULNERABLE'
            $status = '취약'
            $summary = 'LM 또는 NTLMv1 응답을 사용할 수 있는 인증 수준입니다.'
        }
    } else {
        $commandOutput = '- LmCompatibilityLevel: 확인 불가 (DWORD 형식 또는 0~5 범위 오류)'
    }
} catch [System.Management.Automation.ItemNotFoundException] {
    $commandOutput = '- LmCompatibilityLevel: 미설정'
} catch {
    $commandOutput = '- LmCompatibilityLevel: 확인 불가 (조회 실패)'
}

# 2. lib를 통한 결과 저장
$purpose = "LAN Manager 인증 수준 설정을 통해 네트워크 로그온에 사용할 Challenge/ Response 인증 프로토콜을 결정하며, 안전한 인증 절차를 적용하기 위함"
$threat = "안전하지 않은 LAN Manager 인증 수준을 사용하는 경우 인증 트래픽을 가로채기를 통해 악의적인 계정 정보 노출 위험이 존재함"
$criteria_good = '"LAN Manager 인증 수준" 정책에"NTLMv2 응답만 보냄"이 설정되어 있는 경우'
$criteria_bad = '"LAN Manager 인증 수준" 정책에"LM"및"NTLM"인증이 설정되어 있는 경우'
$remediation = "- Windows 2000 : LANManager 인증 7 수준->NTLMv2 응답만 보내기 - Windows 2003, 2008, 2012, 2016, 2019 : 네트워크 보안:LANManager 인증 수준->NTMLv2 응답만 보내기"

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
