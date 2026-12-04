

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-17
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : CD, DVD, USB 메모리 등과 같은 미디어의 자동 실행 방지 등 이동식 미디어에 대한 보안대책 수립
# @Description : 이동식 미디어 자동 실행 기능을 비활성화하여 악성코드 실행 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")

# Parameters
$ITEM_ID = "PC-17"
$ITEM_NAME = "CD, DVD, USB 메모리 등과 같은 미디어의 자동 실행 방지 등 이동식 미디어에 대한 보안대책 수립"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check autorun settings for removable media
$commandExecuted = 'Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer NoDriveTypeAutoRun'
$finalResult = 'MANUAL'
$status = '수동진단'
$allDrivesDisabled = $false
try {
    $policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun -ErrorAction Stop
    $mask = $policy.NoDriveTypeAutoRun
    $allDrivesDisabled = ($mask -is [int] -or $mask -is [uint32]) -and $mask -eq 255
    $commandOutput = "NoDriveTypeAutoRun: $mask"
} catch {
    $commandOutput = "NoDriveTypeAutoRun 조회 실패: $_"
}

# 기관 관리 절차의 수립·이행을 확인한 후 IMPLEMENTED, 미수립 확인 시 ABSENT를 지정한다.
$review = $env:CIIP_PC_MEDIA_PROCEDURE_REVIEW
if ($review -eq 'ABSENT') {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '점검자가 이동식 미디어 관리 절차 미수립을 확인했습니다.'
} elseif ($allDrivesDisabled -and $review -eq 'IMPLEMENTED') {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '모든 드라이브의 자동 실행 금지 정책과 관리 절차 이행을 확인했습니다.'
} elseif ($allDrivesDisabled) {
    $summary = '모든 드라이브의 자동 실행 금지 정책을 확인했습니다. 기관 절차를 검토하고 CIIP_PC_MEDIA_PROCEDURE_REVIEW를 지정하세요.'
} else {
    $summary = '이동식 미디어의 유효 자동 실행 설정과 기관 관리 절차 이행 여부를 확인하세요.'
}

# 2. Define guideline variables
$purpose = 'CD/DVD,USB 메모리 등과 같은 이동식 미디어를 USBport에 연결 시 자동 실행을 차단하기 위함'
$threat = 'CD/DVD, USB 메모리 등과 같은 이동식 미디어가 자동 실행되는 경우 미디어에 탑재된''Autorun.i nf''파일을 통해 다른 응용 프로그램이 자동 실행될 수 있는 위험이 존재함 이동식 미디어가 사용될 때 읽기 기능을 통해 바이러스 감염이 생길 수 있고, 쓰기 기능을 통하여 주요 정보 유출이 발생할 수 있음'
$criteria_good = '미디어 사용 시 자동 실행되지 않고 내부적으로 관리 절차를 수립하여 이행된 경우'
$criteria_bad = '미디어 사용 시 자동 실행되거나 내부적으로 관리 절차가 수립되지 않은 경우'
$remediation = '미디어 자동 실행 방지 설정'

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
