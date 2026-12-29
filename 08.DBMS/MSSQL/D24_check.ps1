# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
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

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-24'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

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
$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = ""

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    WITH registry AS (
        SELECT object_id FROM sys.system_objects
        WHERE type = 'X' AND (name LIKE 'xp[_]reg%' OR name LIKE 'xp[_]instance[_]reg%')
    )
    SELECT (SELECT COUNT(*) FROM registry) AS Procedures, COUNT(*) AS DirectGrants,
    (SELECT COUNT(*) FROM sys.database_permissions
     WHERE state IN ('G','W') AND permission_name IN ('EXECUTE','CONTROL')
        AND (class = 0 OR (class = 3 AND major_id = SCHEMA_ID(N'sys')))
        AND grantee_principal_id IN (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'))) AS ScopedGrants
    FROM registry
    JOIN sys.database_permissions AS permission ON permission.major_id = registry.object_id
    WHERE permission.class = 1 AND permission.permission_name = 'EXECUTE'
        AND permission.state IN ('G','W') AND permission.grantee_principal_id IN
        (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'));
"@

try {
    $inspection_summary = "대상 인스턴스의 점검 증적을 조회할 수 없습니다."
    $rows = @(Get-CiipMssqlRows $ITEM_ID "master" $query)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $counts = @($row.Procedures, $row.DirectGrants)
        if (@($counts | Where-Object { "$_" -notmatch '\A[0-9]{1,9}\z' }).Count -eq 0) {
            $command_result = "- master 레지스트리 관련 확장 저장 프로시저: $($row.Procedures)개`n- guest·public 직접 실행 권한: $($row.DirectGrants)건"
            $inspection_summary = "제한 대상 프로시저 목록과 guest·public의 직접 및 상속 실행 권한을 확인하세요."
            $scoped = "$($row.ScopedGrants)"
            if ($scoped -match '\A[0-9]{1,9}\z') { $command_result += "`n- guest·public 스키마·데이터베이스 단위 실행 권한: ${scoped}건" }
            if ([int]$row.DirectGrants -gt 0) {
                $diagnosis_result = "VULNERABLE"
                $status = "취약"
                $inspection_summary = "레지스트리 관련 시스템 확장 저장 프로시저의 실행 권한을 guest 또는 public에 부여했습니다."
            } elseif ([int]$row.Procedures -gt 0 -and $scoped -match '\A0{1,9}\z') {
                $diagnosis_result = "GOOD"
                $status = "양호"
                $inspection_summary = "레지스트리 관련 시스템 확장 저장 프로시저의 실행 권한을 guest와 public에 부여하지 않았습니다."
            }
        }
    }
}
catch { }

Save-CiipMssqlResult -ItemId $ITEM_ID `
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
