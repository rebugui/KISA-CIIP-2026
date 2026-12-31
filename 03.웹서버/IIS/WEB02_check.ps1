# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-02
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 취약한 비밀번호 사용 제한
# @Description : 관리자 계정의 취약한 비밀번호 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================



$ErrorActionPreference = 'Stop'

# ============================================================================
# 라이브러리 로드
# ============================================================================
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# ============================================================================
# 메타데이터
# ============================================================================
$ITEM_ID = "WEB-02"
$ITEM_NAME = "취약한 비밀번호 사용 제한"
$SEVERITY = "상"

# 가이드라인 정보
$purpose = '관리자 계정의 비밀번호가 복잡도 기준에 맞게 적용되어 있는지 점검하여, 비인가자에 의한 비밀번호 유추 공격 및 관리자 권한 탈취 등을 방지하기 위함'
$threat = '관리자 계정의 비밀번호를 취약하게 설정하여 사용하는 경우, 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 등의 위험이 존재함'
$criteria_good = '관리자 비밀번호가 암호화되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우'
$criteria_bad = '관리자 비밀번호가 암호화되어 있지 않거나, 유추하기 쉬운 비밀번호로 설정된 경우'
$remediation = '복잡도 기준에 맞는 추측하기 어려운 비밀번호 설정'

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS 관리에 사용되는 Windows·도메인 계정과 IIS Manager 사용자에 실제 적용되는 비밀번호 정책을 확인하세요."
$commandExecuted = '실행 없음: net.exe를 찾지 못함'
$commandOutput = "- net.exe: 명령 없음"
$net = Get-Command net.exe -CommandType Application -ErrorAction SilentlyContinue
if ($net) {
    try {
        $commandExecuted = ''
        $policy = Invoke-CiipCommand { & $net.Source accounts 2>$null } -Native `
            -Display "& $(ConvertTo-CiipArgument $net.Source) accounts"
        $commandOutput = "- Windows 로컬 계정 정책: 확인 불가 (종료코드 $LASTEXITCODE)"
        if ($LASTEXITCODE -eq 0 -and $policy) {
            $commandOutput = "- Windows 로컬 계정 정책: 조회 완료 (관리 계정 적용 여부 확인 필요)"
        }
    } catch {
        $commandOutput = "- Windows 로컬 계정 정책: 확인 불가 (조회 오류)"
    }
}

# ============================================================================
# 결과 저장
# ============================================================================
try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $null $null
} catch { $commandOutput += "`n- 참고 IIS 정보: 확인 불가" }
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
    -GuidelineRemediation $remediation `
    -Severity $SEVERITY

Write-Host ""
Write-Host "진단 완료: $status"
Write-Host "판정: $finalResult"
Write-Host "설명: $summary"
Write-Host ""
