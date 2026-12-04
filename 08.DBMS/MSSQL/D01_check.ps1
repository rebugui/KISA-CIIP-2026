# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-01
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 기본계정의 비밀번호, 정책 등을 변경하여 사용
# @Description : DBMS 초기 설치 시 생성되는 기본 계정(sa 등)의 기본 비밀번호
#                변경 여부 및 기본 권한 정책의 적절성을 점검합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"
. (Join-Path $LIB_DIR "mssql_login_inventory.ps1")

# Parameters
$ITEM_ID = "D-01"
$ITEM_NAME = "기본계정의 비밀번호, 정책 등을 변경하여 사용"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = 'DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함'
$threat = 'DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함'
$criteria_good = '기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우'
$criteria_bad = '기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우'
$remediation = '기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server의 기본 관리자 계정 상태를 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server default administrator login state"

$loginQuery = @"
SELECT CASE WHEN is_disabled = 1 THEN 'DISABLED'
            WHEN is_policy_checked = 0 THEN 'ACTIVE_POLICY_OFF'
            ELSE 'ACTIVE' END AS LoginState
FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
"@

try {
    $serverName = Get-MssqlRunningInstanceName
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $loginQuery -ErrorAction Stop)
    if ($rows.Count -ne 1) {
        throw "SQL Server default login inventory is incomplete."
    }
    switch -CaseSensitive ($rows[0].LoginState) {
        "DISABLED" {
            $diagnosis_result = "GOOD"
            $status = "양호"
            $command_result = "기본 SQL 관리자 로그인 비활성"
            $inspection_summary = "기본 SQL 관리자 계정이 비활성화되어 있습니다."
        }
        { $_ -ceq "ACTIVE" -or $_ -ceq "ACTIVE_POLICY_OFF" } {
            $command_result = "기본 SQL 관리자 로그인 활성"
            if ($_ -ceq "ACTIVE_POLICY_OFF") { $command_result += " / 비밀번호 정책 검사 비활성" }
            $inspection_summary = "초기 비밀번호 변경 이력과 기본 관리자 계정의 사용 정책을 확인하세요."
        }
        default { throw "Invalid SQL Server default login state." }
    }
}
catch {
    $inspection_summary = "대상 인스턴스의 기본 SQL 관리자 로그인 상태를 확인할 수 없습니다."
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
