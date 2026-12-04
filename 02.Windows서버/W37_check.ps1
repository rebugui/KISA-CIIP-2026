# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : W-37
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 예약된작업에의심스러운명령이등록되어있는지점검
# @Description : 예약된 작업에 의심스러운 명령 등록 여부 확인으로 백도어 설치 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-37"
$ITEM_NAME = "예약된작업에의심스러운명령이등록되어있는지점검"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}
Write-Host ""

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '작업별 업무 용도, 최근 정기 검토일과 불필요한 작업 제거 기록을 대조하세요.'
$details = [Collections.Generic.List[string]]::new()
$count = 0
try {
    $scheduler = New-Object -ComObject 'Schedule.Service' -ErrorAction Stop
    $scheduler.Connect()
    $folders = [Collections.Generic.Stack[object]]::new()
    $folders.Push($scheduler.GetFolder('\'))
    while ($folders.Count) {
        $folder = $folders.Pop()
        try {
            foreach ($task in $folder.GetTasks(1)) {
                $count++
                $details.Add("작업 $($task.Path), 사용=$($task.Enabled), 상태=$($task.State)")
                try {
                    foreach ($action in $task.Definition.Actions) {
                        $label = "  동작 유형=$($action.Type)"
                        if ($action.Type -eq 0 -and $action.Path) { $label += ", 실행 파일=$($action.Path)" }
                        $details.Add($label)
                    }
                } catch { $details.Add('  동작 메타데이터 조회 미완료') }
            }
        } catch { $details.Add("작업 목록 조회 미완료: $($folder.Path)") }
        try {
            foreach ($child in $folder.GetFolders(0)) { $folders.Push($child) }
        } catch { $details.Add("하위 폴더 목록 조회 미완료: $($folder.Path)") }
    }
} catch { $details.Add("작업 스케줄러 조회 미완료 ($($_.Exception.GetType().Name))") }
$details.Insert(0, "현재 계정이 조회한 예약 작업 $count 개. 숨김 작업 포함, 명령 인수 생략.")
$out = $details -join "`n"

# Define guideline variables
$purpose = "외부 무단 침입 시 설정될 수 있는 불필요한 예약 작업의 등록 여부를 확인하기 위함"
$threat = "일정 시간마다 미리 설정해 둔 프로그램을 실행할 수 있는 예약된 작업은 시작 프로그램과 더불어서 해킹과 트로이 목마, 백 도어를 설치하여 공격하기 좋은 경로로 사용될 위험이 존재함"
$criteria_good = "불필요한 명령어나 파일 등 주기적인 예약 작업의 존재 여부를 주기적으로 점검하고 제거한 경우"
$criteria_bad = "불필요한 명령어나 파일 등 주기적인 예약 작업의 존재 여부를 주기적으로 점검하지 않거나, 불 필 요한 작업을 제거하지 않은 경우"
$remediation = "예약 작업에 대한 주기적인 확인"

# Save results using lib
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted 'Schedule.Service: GetFolder, GetFolders, GetTasks(1), Definition.Actions' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
