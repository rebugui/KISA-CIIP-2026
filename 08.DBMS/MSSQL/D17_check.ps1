# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 하
# @Title       : AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-17'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-17"
$ITEM_NAME = "AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
$SEVERITY = "하"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = 'Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함'
$threat = 'Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함'
$criteria_good = 'AuditTable 접근 권한이 관리자 계정으로 설정한 경우'
$criteria_bad = 'AuditTable 접근 권한이 일반 계정으로 설정한 경우'
$remediation = 'AuditTable 접근 권한을 관리자 계정으로 제한'

# 변수 초기화
$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = ""

$auditQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT
        COUNT(CASE WHEN permission_name = 'VIEW SERVER SECURITY AUDIT' THEN 1 END) AS AuditReaders,
        COUNT(CASE WHEN permission_name = 'CONTROL SERVER' THEN 1 END) AS ServerControllers,
        COUNT(CASE WHEN permission_name = 'ALTER ANY SERVER AUDIT' THEN 1 END) AS AuditEditors,
        COUNT(CASE WHEN principal.type = 'R' THEN 1 END) AS RoleGrants,
        (SELECT COUNT(*) FROM sys.server_audits WHERE is_state_enabled = 1) AS EnabledAudits
    FROM sys.server_permissions AS permission
    JOIN sys.server_principals AS principal ON principal.principal_id = permission.grantee_principal_id
    WHERE permission.class = 100 AND permission.state IN ('G','W')
      AND permission.permission_name IN ('VIEW SERVER SECURITY AUDIT', 'CONTROL SERVER', 'ALTER ANY SERVER AUDIT');
"@

try {
    $inspection_summary = "대상 인스턴스의 감사 관련 서버 권한을 조회할 수 없습니다."
    $rows = @(Get-CiipMssqlRows $ITEM_ID "master" $auditQuery)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $counts = @($row.AuditReaders, $row.ServerControllers, $row.AuditEditors, $row.RoleGrants)
        if (@($counts | Where-Object { "$_" -notmatch '\A[0-9]{1,9}\z' }).Count -eq 0 -and
            [long]$row.RoleGrants -le ([long]$row.AuditReaders + [long]$row.ServerControllers + [long]$row.AuditEditors)) {
            $command_result = @(
                "- VIEW SERVER SECURITY AUDIT 직접 부여: $($row.AuditReaders)건"
                "- CONTROL SERVER 직접 부여: $($row.ServerControllers)건"
                "- ALTER ANY SERVER AUDIT 직접 부여: $($row.AuditEditors)건"
                "- 서버 역할에 부여한 권한: $($row.RoleGrants)건"
            ) -join "`n"
            if ($null -ne $row.EnabledAudits -and "$($row.EnabledAudits)" -match '^\d{1,9}$') { $command_result += "`n- 활성 감사: $($row.EnabledAudits)개" }
            $inspection_summary = "감사 권한의 직접 부여와 역할 상속, 감사 사양 및 저장소 접근을 승인 목록과 대조하세요."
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
