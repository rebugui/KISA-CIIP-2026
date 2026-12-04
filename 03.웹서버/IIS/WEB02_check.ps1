# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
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
$LIB_DIR = Join-Path $SCRIPT_DIR "..\..\lib"
. "${LIB_DIR}\result_manager.ps1"

# ============================================================================
# 메타데이터
# ============================================================================
$ITEM_ID = "WEB-02"
$ITEM_NAME = "취약한비밀번호사용제한"
$SEVERITY = "상"

# 가이드라인 정보
$GUIDELINE_PURPOSE = "관리자 계정의 취약한 비밀번호 설정을 방지하여 무단 접근 위험 감소"
$GUIDELINE_THREAT = "관리자 계정의 비밀번호를 취약하게 설정할 경우 비인가자의 비밀번호 유추 공격으로 관리자 권한 탈취 및 시스템 침입 위험 존재"
$GUIDELINE_CRITERIA_GOOD = "비밀번호 복잡도 정책이 설정되어 있거나, 유추하기 어려운 비밀번호로 설정된 경우"
$GUIDELINE_CRITERIA_BAD = "기본 비밀번호나 취약한 비밀번호를 사용하는 경우"
$GUIDELINE_REMEDIATION = "복잡도 기준에 맞는 추측하기 어려운 비밀번호 설정"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS 관리에 사용되는 Windows·도메인 계정과 IIS Manager 사용자에 실제 적용되는 비밀번호 정책을 확인하세요."
$commandExecuted = "net accounts"
$commandOutput = "Windows 로컬 계정 정책을 조회할 수 없습니다."
$net = Get-Command net.exe -CommandType Application -ErrorAction SilentlyContinue
if ($net) {
    try {
        $policy = & $net.Source accounts 2>$null
        if ($LASTEXITCODE -eq 0 -and $policy) {
            $commandOutput = ($policy -join "`n")
        }
    } catch {
        $commandOutput = "Windows 로컬 계정 정책을 조회할 수 없습니다."
    }
}

# ============================================================================
# 결과 저장
# ============================================================================
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $GUIDELINE_PURPOSE `
    -GuidelineThreat $GUIDELINE_THREAT `
    -GuidelineCriteriaGood $GUIDELINE_CRITERIA_GOOD `
    -GuidelineCriteriaBad $GUIDELINE_CRITERIA_BAD `
    -GuidelineRemediation $GUIDELINE_REMEDIATION `
    -Severity $SEVERITY

Write-Host ""
Write-Host "진단 완료: $status"
Write-Host "판정: $finalResult"
Write-Host "설명: $summary"
Write-Host ""
