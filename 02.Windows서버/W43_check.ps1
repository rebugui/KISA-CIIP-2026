# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-43
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 이벤트 로그 파일 접근 통제 설정
# @Description : 이벤트 로그 파일 접근 통제로 로그 파일 훼손 및 변조 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-43"
$ITEM_NAME = "이벤트 로그 파일 접근 통제 설정"
$SEVERITY = "중"
$CATEGORY = "4.로그관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

. (Join-Path $PSScriptRoot "lib/event-log-acl.ps1")
Start-CiipCommandLog
$inspection = Get-CiipEventLogAclEvidence
$finalResult = $inspection.Result
$summary = $inspection.Summary
$commandOutput = $inspection.Output
$commandExecuted = $inspection.Command
$status = switch ($finalResult) {
    'GOOD' { '양호' }
    'VULNERABLE' { '취약' }
    default { '수동진단' }
}

# Define guideline variables
$purpose = "원격에서 로그 파일에 접근하는 것을 차단하여 로그 파일의 훼손 및 변조를 차단하기 위함"
$threat = "원격 익명 사용자의 시스템 로그 파일에 접근이 가능한 경우'중요 시스템 로그' 파일 및'응용 프로그램 로그'등 중요 보안 감사 정보의 변조·삭제·유출의 위험이 존재함"
$criteria_good = "로그 디렉터리의 접근 권한에 Everyone 권한이 없는 경우"
$criteria_bad = "로그 디렉터리의 접근 권한에 Everyone 권한이 있는 경우"
$remediation = "로그 디렉터리의 접근 권한에 Everyone 제거"

try {
    $ciipWeb = @(Invoke-CiipCommand { Get-CimInstance Win32_Service -Filter "Name='W3SVC'" -ErrorAction Stop } -Fields Name,State,StartMode)
    $commandOutput += "`n- 참고 IIS 서비스(W3SVC): $(if ($ciipWeb.Count) { "$($ciipWeb[0].State), 시작 유형 $($ciipWeb[0].StartMode)" } else { '미설치' })"
} catch { $commandOutput += "`n- 참고 IIS 서비스(W3SVC): 확인 불가" }

# Save results using lib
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
    -ScriptDir $SCRIPT_DIR

exit 0
