# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-25
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 상
# @Title       : 주기적 보안 패치 및 벤더 권고 사항 적용
# @Description : MSSQL 보안패치 적용 현황 및 최신 버전 사용 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([switch]$PrintEvidenceSql)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
if ($PrintEvidenceSql) { Get-CiipMssqlEvidenceSql 'D-25'; exit 0 }
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-25"
$ITEM_NAME = "주기적 보안 패치 및 벤더 권고 사항 적용"
$SEVERITY = "상"
$CATEGORY = "4.패치관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '안전한 버전의 데이터베이스를 사용하여 알려진 보안 취약점으로 인한 공격을 차단하기 위함'
$threat = '안전하지 않은 버전을 사용할 경우, 알려진 보안 취약점을 통해 시스템에 침투하거나 데이터의 탈취, 악성 코드 감염 및 서비스 중단 등의 보안 사고를 초래할 위험이 존재함'
$criteria_good = '보안 패치가 적용된 버전을 사용하는 경우'
$criteria_bad = '보안 패치가 적용되지 않는 버전을 사용하는 경우'
$remediation = '보안 패치가 적용된 버전으로 업데이트'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실행 중인 SQL Server 데이터베이스 엔진의 대상 인스턴스를 확인하세요."
$command_result = ""
$commandExecuted = ""
$versionQuery = "SELECT SERVERPROPERTY('productversion') AS ProductVersion, SERVERPROPERTY('productlevel') AS ProductLevel, SERVERPROPERTY('edition') AS Edition;"

try {
    $inspection_summary = "SQL Server에 연결하거나 실행 빌드를 조회할 수 없습니다."
    $rows = @(Get-CiipMssqlRows $ITEM_ID "master" $versionQuery)
    if ($rows.Count -eq 1 -and "$($rows[0].ProductVersion)" -match '\A[0-9]+(\.[0-9]+){3}\z') {
        $command_result = @(
            "- SQL Server 버전: $($rows[0].ProductVersion)"
            if ($rows[0].Edition) { "- 에디션: $($rows[0].Edition)" }
            if ($rows[0].ProductLevel) { "- 업데이트 레벨: $($rows[0].ProductLevel)" }
        ) -join "`n"
        $inspection_summary = "실행 빌드는 확인했습니다. 기관 승인 빌드의 입력 형식과 승인 자료 경로 및 읽기 권한을 확인하세요."
        $approval = Get-CiipMssqlPolicy $ITEM_ID 'APPROVED_BUILD'
        $approvedBuild = if ($approval -and $approval.Lines.Count -eq 1) { $approval.Lines[0] }
        $inspection_summary = "Microsoft 보안 권고를 검토하고 대상 인스턴스의 기관 승인 빌드를 CIIP_MSSQL_APPROVED_BUILD에 지정하세요."
        if ($approvedBuild -match '\A[0-9]+(\.[0-9]+){3}\z') {
            $command_result += "`n- 기관 승인 빌드: $approvedBuild"
            if ([string]$rows[0].ProductVersion -ceq $approvedBuild) {
                $diagnosis_result = "GOOD"
                $status = "양호"
                $inspection_summary = "실행 빌드가 기관의 승인 빌드와 일치합니다."
            } else {
                $inspection_summary = "실행 빌드와 승인 빌드가 다릅니다. Microsoft 보안 권고에서 해당 빌드의 누적 업데이트(CU) 또는 보안 업데이트(GDR)에 필요한 패치가 포함됐는지 확인하세요."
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
