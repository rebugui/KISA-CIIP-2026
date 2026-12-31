

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-06
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 관리자 그룹에 최소한의 사용자 포함
# @Description : 관리자 그룹에 최소한의 사용자 포함 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-06"
$ITEM_NAME = "관리자 그룹에 최소한의 사용자 포함"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check Administrators group members
Start-CiipCommandLog
$commandExecuted = ''
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '관리자 권한이 필요한 인원인지 승인 목록과 대조하고, 중첩 그룹의 실제 구성원도 확인하세요.'
try {
    $members = @(Invoke-CiipCommand { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop })
    $details = foreach ($member in $members) { "- 구성원: $($member.Name) ($($member.ObjectClass))" }
    $commandOutput = (@("- 관리자 그룹 직접 구성원: $($members.Count)개") + @($details)) -join "`n"
    # ObjectClass는 표시 언어에 따라 번역될 수 있다.
    if ($members.Count -eq 0 -or ($members.Count -eq 1 -and $members[0].ObjectClass -in 'User','사용자' -and $members[0].Name)) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '조회된 관리자 그룹의 사용자 수가 1명 이하입니다.'
    }
} catch {
    $commandOutput = '- 관리자 그룹 직접 구성원: 확인 불가 (조회 실패)'
}

# 2. lib를 통한 결과 저장
$purpose = "관리자 그룹 구성원에 불필요한 사용자의 포함 여부를 점검하여, 관리 권한 사용자를 최소화하고자함"
$threat = "Administrators와 같은 관리자 그룹에 속한 구성원은 컴퓨터 시스템에 대한 완전하고 제한 없는 액세스 권한을 가지므로, 사용자를 관리자 그룹에 포함하면 비인가 사용자에 대한 과도한 관리 권한이 부여되어 내부 정보 유출 위험이 존재함"
$criteria_good = "Administrators 그룹의 구성원을 1명 이하로 유지하거나, 불필요한 관리자 계정이 존재하지 않는 경우"
$criteria_bad = "Administrators 그룹에 불필요한 관리자 계정이 존재하는 경우"
$remediation = "Administrators 그룹에 포함된 불필요한 계정 제거"

if ($null -eq $members) {
    try {
        . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
        $commandOutput += Get-CiipGroupNote 'S-1-5-32-544'
    } catch { $commandOutput += "`n- 참고 관리자 그룹 대체 조회: 확인 불가" }
}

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
