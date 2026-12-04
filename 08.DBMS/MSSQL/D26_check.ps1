# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-26
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : DBMS 감사 로깅 점검
# @Description : 보안 감사 로그 기록 및 관리를 통한 추적성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-26"
$ITEM_NAME = "DBMS 감사 로깅 점검"
$SEVERITY = "상"
$CATEGORY = "4.패치관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함'
$threat = '감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함'
$criteria_good = 'DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우'
$criteria_bad = 'DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우'
$remediation = 'DBMS에 대한 감사 로그 저장 정책 수립, 적용'

# 변수 초기화
$database = 'master'
if ($args.Count -gt 0 -and $args[0]) {
    $database = [string]$args[0]
}
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = "Get-Service (SQL Server Database Engine)"

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT COUNT(*) AS Total,
        COUNT(CASE WHEN audit.is_state_enabled = 1 THEN 1 END) AS Enabled,
        COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1 THEN 1 END) AS Started,
        (SELECT COUNT(*) FROM sys.server_audit_specifications AS spec
         JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
         JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
         WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1) AS ServerSpecs,
        (SELECT COUNT(*) FROM sys.database_audit_specifications AS spec
         JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
         JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
         WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1) AS DatabaseSpecs,
        COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1
            AND audit.predicate IS NOT NULL THEN 1 END) AS Filtered
    FROM sys.server_audits AS audit
    LEFT JOIN sys.dm_server_audit_status AS runtime ON runtime.audit_id = audit.audit_id;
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
        $commandExecuted = "read-only SQL Server Audit configuration and runtime state"
        $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database $database -Query $query -ErrorAction Stop)
        if ($rows.Count -eq 1) {
            $row = $rows[0]
            $counts = @($row.Total, $row.Enabled, $row.Started, $row.ServerSpecs, $row.DatabaseSpecs, $row.Filtered)
            if (@($counts | Where-Object { "$_" -notmatch '\A[0-9]{1,9}\z' }).Count -eq 0 -and [long]$row.Started -le [long]$row.Enabled -and
                [long]$row.Enabled -le [long]$row.Total -and [long]$row.Filtered -le [long]$row.Started) {
                $command_result = "SQL Server Audit 구성 $($row.Total)개, 활성화 $($row.Enabled)개, 실행 중 $($row.Started)개, 실행 대상에 연결된 활성 서버 감사 사양 $($row.ServerSpecs)개, 선택한 DB의 활성 감사 사양 $($row.DatabaseSpecs)개, 실행 중 필터 적용 감사 $($row.Filtered)개"
                $inspection_summary = "선택한 데이터베이스($database)의 감사 사양과 실제 기록을 기관 정책의 이벤트, 보존 기간, 접근 권한과 대조하세요."
                if ([long]$row.Started -eq 0) {
                    $inspection_summary = "실행 중인 SQL Server Audit이 없습니다. 기관 정책에 따라 다른 감사 수단의 실제 기록 여부를 확인하세요."
                }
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
