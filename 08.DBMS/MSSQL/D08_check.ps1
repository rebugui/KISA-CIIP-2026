# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# [점검 항목 상세]
# @ID          : D-08
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 안전한암호화알고리즘사용
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "../../lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "D-08"
$ITEM_NAME = "안전한암호화알고리즘사용"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '안전한 해시 알고리즘 사용으로 데이터의 기밀성 및 무결성을 보장하고, 사용자 인증을 강화하기 위함'
$threat = 'SHA-1이나 MD5와 같은 오래된 알고리즘 사용 시 공격자의 무차별 대입 공격 등으로 비밀번호 유추가 가능하며, 데이터 변조 및 유출의 위험이 존재함'
$criteria_good = '해시 알고리즘 SHA-256 이상의 암호화 알고리즘을 사용하고 있는 경우'
$criteria_bad = '해시 알고리즘 SHA-256 미만의 암호화 알고리즘을 사용하고 있는 경우'
$remediation = 'SHA-256 이상의 암호화 알고리즘 적용'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "대상 SQL Server의 전체 로그인 검증 형식을 읽을 수 있는 관리자 권한을 확인하세요."
$command_result = ""
$commandExecuted = "read-only SQL Server verifier format counts"

$query = @'
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT COUNT(*) AS Total,
           COUNT(CASE WHEN SUBSTRING(password_hash, 1, 1) IN (0x02, 0x03) THEN 1 END) AS Strong,
           COUNT(CASE WHEN SUBSTRING(password_hash, 1, 1) = 0x01 THEN 1 END) AS Weak
    FROM sys.sql_logins WHERE is_disabled = 0;
'@

try {
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $service = Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2
    if (@($service).Count -eq 1 -and $env:COMPUTERNAME) {
        $serverName = $env:COMPUTERNAME
        if ($service.Name -like 'MSSQL$*') {
            $serverName += '\' + $service.Name.Substring(6)
        }
        $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database "master" -Query $query -ErrorAction Stop)
        if ($rows.Count -eq 1 -and "$($rows[0].Total)" -match '^[0-9]{1,9}$' -and
            "$($rows[0].Strong)" -match '^[0-9]{1,9}$' -and "$($rows[0].Weak)" -match '^[0-9]{1,9}$') {
            $total = [int]$rows[0].Total
            $strong = [int]$rows[0].Strong
            $weak = [int]$rows[0].Weak
            $unknown = $total - $strong - $weak
            if ($unknown -ge 0) {
                $command_result = "활성 SQL 로그인 ${total}개, 버전 2·3 검증값 ${strong}개, 버전 1 검증값 ${weak}개, 확인 필요 ${unknown}개"
                if ($weak -gt 0) {
                    $diagnosis_result = "VULNERABLE"
                    $status = "취약"
                    $inspection_summary = "활성 SQL 로그인에 레거시 비밀번호 검증 형식이 남아 있습니다."
                }
                elseif ($total -gt 0 -and $unknown -eq 0) {
                    $diagnosis_result = "GOOD"
                    $status = "양호"
                    $inspection_summary = "활성 SQL 로그인에 SHA-512 기반 검증 형식이 적용됩니다."
                }
            }
        }
    }
}
catch {
    $inspection_summary = "SQL Server 서비스 또는 로그인 검증 형식 통계를 조회할 수 없습니다."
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
