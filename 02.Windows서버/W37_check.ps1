# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-37
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 예약된 작업에 의심스러운 명령이 등록되어 있는지 점검
# @Description : 예약된 작업에 의심스러운 명령 등록 여부 확인으로 백도어 설치 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-37"
$ITEM_NAME = "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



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
$complete = $true
$pendingQuery = "New-Object -ComObject 'Schedule.Service' -ErrorAction Stop"
try {
    $scheduler = New-Object -ComObject 'Schedule.Service' -ErrorAction Stop
    Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $scheduler)
    $pendingQuery = $null
    Invoke-CiipCommand { $scheduler.Connect() }
    $folders = [Collections.Generic.Stack[object]]::new()
    $pendingQuery = '$scheduler.GetFolder(''\'')'
    $rootFolder = $scheduler.GetFolder('\')
    Add-CiipCommandResult -Display $pendingQuery -Value $rootFolder -Fields Path
    $pendingQuery = $null
    $folders.Push($rootFolder)
    while ($folders.Count) {
        $folder = $folders.Pop()
        try {
            $pendingQuery = '$folder.GetTasks(1)'
            $tasks = $folder.GetTasks(1)
            Add-CiipCommandResult -Display $pendingQuery -Value $tasks -Fields Path,Enabled,State
            $pendingQuery = $null
            foreach ($task in $tasks) {
                $count++
                $details.Add("- 작업 $count 경로: $($task.Path)")
                $details.Add("- 작업 $count 사용 여부: $(if ($null -eq $task.Enabled) { '확인 불가' } elseif ($task.Enabled) { '사용' } else { '사용 안 함' })")
                $details.Add("- 작업 $count 상태: $($task.State)")
                try {
                    $pendingQuery = '$task.Definition.Actions'
                    $actions = $task.Definition.Actions
                    Add-CiipCommandResult -Display $pendingQuery -Value $actions -Fields Type,Path,Arguments,WorkingDirectory
                    $pendingQuery = $null
                    foreach ($action in $actions) {
                        $details.Add("- 작업 $count 동작 유형: $($action.Type)")
                        if ($action.Type -eq 0 -and $action.Path) {
                            $details.Add("- 작업 $count 실행 파일: $($action.Path)")
                            if ($action.Arguments) { $details.Add("- 작업 $count 명령 인수: $($action.Arguments)") }
                        }
                    }
                } catch {
                    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
                    $details.Add("- 작업 $count 동작: 확인 불가")
                }
            }
        } catch {
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
            $complete = $false
            $details.Add("- 작업 목록: 확인 불가 ($($folder.Path))")
        }
        try {
            $pendingQuery = '$folder.GetFolders(0)'
            $children = $folder.GetFolders(0)
            Add-CiipCommandResult -Display $pendingQuery -Value $children -Fields Path
            $pendingQuery = $null
            foreach ($child in $children) { $folders.Push($child) }
        } catch {
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_; $pendingQuery = $null }
            $complete = $false
            $details.Add("- 하위 폴더 목록: 확인 불가 ($($folder.Path))")
        }
    }
} catch {
    $complete = $false
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $details.Add('- 작업 스케줄러: 확인 불가')
}
$total = if ($complete) { "$($count)개" } elseif ($count) { "확인 불가 (일부 $($count)개 확인)" } else { '확인 불가' }
$details.Insert(0, "- 조회한 예약 작업: $total (숨김 작업 포함)")
$out = $details -join "`n"

# Define guideline variables
$purpose = "외부 무단 침입 시 설정될 수 있는 불필요한 예약 작업의 등록 여부를 확인하기 위함"
$threat = "일정 시간마다 미리 설정해 둔 프로그램을 실행할 수 있는 예약된 작업은 시작 프로그램과 더불어서 해킹과 트로이 목마, 백도어를 설치하여 공격하기 좋은 경로로 사용될 위험이 존재함"
$criteria_good = "불필요한 명령어나 파일 등 주기적인 예약 작업의 존재 여부를 주기적으로 점검하고 제거한 경우"
$criteria_bad = "불필요한 명령어나 파일 등 주기적인 예약 작업의 존재 여부를 주기적으로 점검하지 않거나, 불필 요한 작업을 제거하지 않은 경우"
$remediation = "예약 작업에 대한 주기적인 확인"

# Save results using lib
try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $out += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
} catch { $out += "`n- 참고 추가 조회: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted '실행 없음: 작업 스케줄러 조회 전 중단' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
