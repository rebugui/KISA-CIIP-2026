# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-16
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 하
# @Title       : Windows 인증 모드 사용
# @Description : MSSQL Server가 Windows 인증 모드만 사용하도록 설정되어 있는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-16'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-16"
$ITEM_NAME = "Windows 인증 모드 사용"
$SEVERITY = "하"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '적절한 Windows 인증 모드를 적용하여 적합한 복잡성 수준을 유지하기 위함'
$threat = '혼합 인증 모드를 사용하고 sa 계정이 활성화되어 있는 경우, 잘 알려진 sa 계정에 대한 계정 추측 공격의 위험이 존재함'
$criteria_good = 'Windows 인증 모드를 사용하고 sa 계정이 비활성화되어 있는 경우 sa 계정 활성화 시 강력한 암호 정책을 설정한 경우'
$criteria_bad = '혼합 인증 모드를 사용하고, 활성화된 sa 계정에 대한 강력한 암호 정책 설정을 하지 않은 경우'
$remediation = 'Windows 인증 모드 사용'

# 변수 초기화
$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진 인스턴스를 하나로 확인할 수 없습니다."
$command_result = ""
$commandExecuted = ""

$query = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT CONVERT(int, SERVERPROPERTY('IsIntegratedSecurityOnly')) AS Mode,
        CONVERT(int, is_disabled) AS Disabled, CONVERT(int, is_policy_checked) AS Policy
    FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
"@

try {
    $inspection_summary = "대상 인스턴스의 인증 모드와 기본 관리자 로그인 상태를 확인할 수 없습니다."
    $rows = @(Get-CiipMssqlRows $ITEM_ID "master" $query)
    if ($rows.Count -eq 1) {
        $row = $rows[0]
        $state = "$($row.Mode):$($row.Disabled):$($row.Policy)"
        if ($state -match '\A[01]:[01]:[01]\z') {
            $command_result = @(
                "- 인증 모드: $(@('혼합 인증','통합 인증 전용')[[int]$row.Mode])"
                "- 기본 관리자 로그인: $(@('활성','비활성')[[int]$row.Disabled])"
                "- 비밀번호 정책: $(@('미적용','적용')[[int]$row.Policy])"
            ) -join "`n"
            $inspection_summary = "대상 인증 정책과 기본 관리자 로그인에 적용되는 비밀번호 정책의 강도를 확인하세요."
            if ($state -like '1:1:*') {
                $diagnosis_result = "GOOD"
                $status = "양호"
                $inspection_summary = "통합 인증 전용이며 기본 관리자 로그인이 비활성화되어 있습니다."
            } elseif ($state -eq '0:0:0') {
                $diagnosis_result = "VULNERABLE"
                $status = "취약"
                $inspection_summary = "혼합 인증 모드에서 활성 기본 관리자 로그인에 비밀번호 정책을 적용하지 않습니다."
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
