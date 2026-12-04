# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-23
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : xp_cmdshell 사용 제한
# @Description : xp_cmdshell 확장 저장 프로시저 비활성화 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-23"
$ITEM_NAME = "xp_cmdshell 사용 제한"
$SEVERITY = "상"
$CATEGORY = "3.옵션관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '불필요하게 활성화되어 있는 xp_cmdshell를 제한하여 공격자의 무단 접근 및 악성 코드의 실행 위험을 감소시키기 위함'
$threat = '해킹 툴에서 자주 이용되고 있으며, 권한 상승이나 데이터 유출 등의 위험이 존재함'
$criteria_good = 'xp_cmdshell이 비활성화되어 있거나, 활성화되어 있으면 다음의 조건을 모두 만족하는 경우 1. public의 실행(Execute)권한이 부여되어 있지 않은 경우 2. 서비스 계정(애플리케이션 연동)에 sysadmin 권한이 부여되어 있지 않은 경우'
$criteria_bad = 'xp_cmdshell이 활성화되어 있고, 양호의 조건을 만족하지 않는 경우'
$remediation = 'xp_cmdshell 설정 값을 0 또는 False로 설정'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = "Get-Service (SQL Server Database Engine)"

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT CONVERT(int, value_in_use) AS Enabled,
        CASE WHEN EXISTS (
            SELECT 1 FROM sys.database_permissions
            WHERE class = 1 AND major_id = OBJECT_ID(N'sys.xp_cmdshell')
                AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public')
                AND permission_name = 'EXECUTE' AND state IN ('G','W')
        ) THEN 1 ELSE 0 END AS PublicExecute
    FROM sys.configurations WHERE name = 'xp_cmdshell';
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
        $inspection_summary = "대상 인스턴스의 xp_cmdshell 실행 설정과 권한을 조회할 수 없습니다."
        Import-Module SqlServer -ErrorAction SilentlyContinue
        $commandExecuted = "read-only SQL Server configuration and public grant"
        $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database "master" -Query $query -ErrorAction Stop)
        if ($rows.Count -eq 1) {
            $row = $rows[0]
            $state = "$($row.Enabled):$($row.PublicExecute)"
            if ($state -match '\A[01]:[01]\z') {
                $command_result = "xp_cmdshell 실행 설정=$($row.Enabled), public 직접 실행 권한=$($row.PublicExecute)"
                $inspection_summary = "xp_cmdshell이 활성화되어 있습니다. 상속된 public 실행 권한과 애플리케이션 연동 계정의 sysadmin 권한을 확인하세요."
                if ($state -like '0:*') {
                    $diagnosis_result = "GOOD"
                    $status = "양호"
                    $inspection_summary = "xp_cmdshell의 실행 설정이 비활성화되어 있습니다."
                } elseif ($state -eq '1:1') {
                    $diagnosis_result = "VULNERABLE"
                    $status = "취약"
                    $inspection_summary = "xp_cmdshell이 활성화되어 있고 public에 직접 실행 권한을 부여했습니다."
                }
            }
        }
    }
}
catch { }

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
