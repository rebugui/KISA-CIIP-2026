# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : DBA이외의인가되지않은사용자가시스템테이블에접근할수없도록설정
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
$ITEM_ID = "D-11"
$ITEM_NAME = "DBA이외의인가되지않은사용자가시스템테이블에접근할수없도록설정"
$SEVERITY = "상"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함'
$threat = '시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음'
$criteria_good = '시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우'
$criteria_bad = '시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우'
$remediation = '시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server 엔진과 master의 시스템 개체 권한 조회 범위를 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server master system object grants"

$grantQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT COUNT_BIG(*) AS Total,
           COUNT_BIG(CASE WHEN principal.name IN ('public', 'guest') THEN 1 END) AS Broad
    FROM sys.database_permissions AS permission
    JOIN sys.database_principals AS principal ON principal.principal_id = permission.grantee_principal_id
    JOIN sys.system_objects AS object ON object.object_id = permission.major_id
    WHERE permission.class = 1 AND permission.state IN ('G', 'W')
      AND permission.permission_name IN ('SELECT', 'EXECUTE')
      AND object.schema_id = SCHEMA_ID('sys');
"@

try {
    $serverName = Get-MssqlRunningInstanceName
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $grantQuery -ErrorAction Stop)
    if ($rows.Count -ne 1 -or "$($rows[0].Total)" -cnotmatch '\A[0-9]{1,9}\z' -or
        "$($rows[0].Broad)" -cnotmatch '\A[0-9]{1,9}\z') {
        throw "Invalid SQL Server system object grant inventory."
    }
    $total = [int]$rows[0].Total
    $broad = [int]$rows[0].Broad
    if ($broad -gt $total) {
        throw "Inconsistent SQL Server system object grant counts."
    }
    $command_result = "master sys 개체에 기록된 SELECT·EXECUTE 직접 부여 ${total}건, public·guest 대상 ${broad}건"
    $inspection_summary = "제품 기본 권한과 별도 부여를 구분하고 각 데이터베이스의 실효 접근을 DBA 승인 범위와 대조하세요."
}
catch {
    $inspection_summary = "대상 인스턴스의 master 시스템 개체 권한을 확인할 수 없습니다."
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
