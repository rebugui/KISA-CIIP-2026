# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-24
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : Registry Procedure 권한 제한
# @Description : 레지스트리 관련 확장 저장 프로시저의 실행 권한 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-24"
$ITEM_NAME = "Registry Procedure 권한 제한"
$SEVERITY = "상"
$CATEGORY = "3.옵션관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '불필요한 RegistryProcedure의 권한 설정을 확인하고 제한하여 시스템의 보안 및 안정성을 강화하기 위함'
$threat = '불필요한 레지스트리 접근 권한이 제한되지 않는 경우, 공격자가 시스템을 변경하거나 악성 소프트웨어를 설치하여 권한 상승, 데이터 유출, 시스템 장애를 발생시킬 위험이 존재함'
$criteria_good = '제한이 필요한 시스템 확장 저장 프로 시저들이 DBA 외 guest/public에게 부여되지 않은 경우'
$criteria_bad = '제한이 필요한 시스템 확장 저장 프로 시저들이 DBA 외 guest/public에게 부여된 경우'
$remediation = 'guest/public에게 부여된 시스템 확장 저장 프로 시저 권한 제거'

# 변수 초기화
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = "Get-Service (SQL Server Database Engine)"

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    WITH registry AS (
        SELECT object_id FROM sys.system_objects
        WHERE type = 'X' AND (name LIKE 'xp[_]reg%' OR name LIKE 'xp[_]instance[_]reg%')
    )
    SELECT (SELECT COUNT(*) FROM registry) AS Procedures, COUNT(*) AS DirectGrants
    FROM registry
    JOIN sys.database_permissions AS permission ON permission.major_id = registry.object_id
    WHERE permission.class = 1 AND permission.permission_name = 'EXECUTE'
        AND permission.state IN ('G','W') AND permission.grantee_principal_id IN
        (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'));
"@

try {
    $services = @(Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2)
    if ($services.Count -eq 1 -and $env:COMPUTERNAME) {
        $serverName = $env:COMPUTERNAME
        if ($services[0].Name -like 'MSSQL$*') {
            $serverName += '\' + $services[0].Name.Substring(6)
        }
        $inspection_summary = "대상 인스턴스의 점검 증적을 조회할 수 없습니다."
        Import-Module SqlServer -ErrorAction SilentlyContinue
        $commandExecuted = "read-only SQL Server registry procedure grants"
        $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database "master" -Query $query -ErrorAction Stop)
        if ($rows.Count -eq 1) {
            $row = $rows[0]
            $counts = @($row.Procedures, $row.DirectGrants)
            if (@($counts | Where-Object { "$_" -notmatch '\A[0-9]{1,9}\z' }).Count -eq 0) {
                $command_result = "master 레지스트리 관련 확장 저장 프로시저 $($row.Procedures)개, guest·public 직접 실행 권한 $($row.DirectGrants)건"
                $inspection_summary = "제한 대상 프로시저 목록과 guest·public의 직접 및 상속 실행 권한을 확인하세요."
            }
        }
    }
}
catch { }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status "수동진단" `
    -FinalResult "MANUAL" `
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
Write-Host "진단 완료: $ITEM_ID (MANUAL)"

exit 0
