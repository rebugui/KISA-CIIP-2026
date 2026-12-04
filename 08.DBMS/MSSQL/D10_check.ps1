# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 원격에서DB서버로의접속제한
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"
. (Join-Path $LIB_DIR "mssql_login_inventory.ps1")

# Parameters
$ITEM_ID = "D-10"
$ITEM_NAME = "원격에서DB서버로의접속제한"
$SEVERITY = "상"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함'
$threat = 'DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함'
$criteria_good = 'DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우'
$criteria_bad = 'DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우'
$remediation = 'DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 리스너 조회 권한을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server TCP listener state"

$listenerQuery = @"
SELECT COUNT_BIG(*) AS Total,
       COUNT_BIG(CASE WHEN ip_address IN ('0.0.0.0', '::') THEN 1 END) AS Wildcard
FROM sys.dm_tcp_listener_states WHERE type = 0 AND state = 0;
"@

try {
    $serverName = Get-MssqlRunningInstanceName
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $listenerQuery -ErrorAction Stop)
    if ($rows.Count -ne 1 -or "$($rows[0].Total)" -cnotmatch '\A[0-9]{1,9}\z' -or
        "$($rows[0].Wildcard)" -cnotmatch '\A[0-9]{1,9}\z') {
        throw "Invalid SQL Server listener inventory."
    }
    $total = [int]$rows[0].Total
    $wildcard = [int]$rows[0].Wildcard
    if ($wildcard -gt $total) {
        throw "Inconsistent SQL Server listener counts."
    }
    $command_result = "활성 T-SQL TCP 리스너 ${total}개, 전체 인터페이스 바인딩 ${wildcard}개"
    $inspection_summary = "리스너의 실제 접근 경로에서 적용되는 Windows 방화벽과 네트워크 정책을 승인된 원격 IP 목록과 대조하세요."
}
catch {
    $inspection_summary = "대상 인스턴스의 활성 리스너를 확인할 수 없습니다."
}

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $diagnosis_result `
    -InspectionSummary $inspection_summary `
    -CommandResult $command_result `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($diagnosis_result)"

exit 0
