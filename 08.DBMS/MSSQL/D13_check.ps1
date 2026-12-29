# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : D-13
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용
# @Description : 불필요한ODBC/OLE-DB데이터소스와드라이브를제거하여사용 관리를 통한 DBMS 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-13"
$ITEM_NAME = "불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용"
$SEVERITY = "중"
$CATEGORY = "2.접근제어"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '불필요한 데이터 소스 및 드라이버를 제거함으로써 비인가자에 의한 데이터베이스 접속 및 자료 유출을 차단하기 위함'
$threat = '불필요한 ODBC/OLE-DB 데이터 소스를 통한 비인가자의 데이터베이스 접속 및 주요 정보 유출에 대한 위험이 발생할 수 있음'
$criteria_good = '불필요한 ODBC/OLE-DB가 설치되지 않은 경우'
$criteria_bad = '불필요한 ODBC/OLE-DB가 설치된 경우'
$remediation = '불필요한 ODBC/OLE-DB 제거'

# 변수 초기화
$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = ""
$command_result = ""
$commandExecuted = ""
$resultDetails = @()
$facts = @()

if (!(Test-CiipMssqlLocalEvidenceTarget)) {
    $diagnosis_result = 'MANUAL'
    $status = '수동진단'
    $inspection_summary = '대상 SQL Server의 Windows 호스트에서 이 항목을 실행하세요.'
    $command_result = '- 원격 대상 Windows 호스트 DSN: 확인 불가'
    $commandExecuted = '실행 없음: 원격 대상이라 Windows 레지스트리를 조회하지 않음'
} else {
    # ODBC 데이터소스 확인
    try {
        # 시스템 DSN 확인
        $odbcRegPath = "HKLM:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources"
        if (Invoke-CiipCommand { Test-Path $odbcRegPath } -Display "Test-Path $(ConvertTo-CiipArgument $odbcRegPath)") {
            $systemDSNs = Invoke-CiipCommand { Get-Item -Path $odbcRegPath | Select-Object -ExpandProperty Property } -Display "Get-Item -Path $(ConvertTo-CiipArgument $odbcRegPath) | Select-Object -ExpandProperty Property"
            $facts += "- 시스템 DSN: $($systemDSNs.Count)개"
            $resultDetails += "시스템 DSN 수: $($systemDSNs.Count)"
            foreach ($dsn in $systemDSNs) {
                $facts += "- 시스템 DSN 이름: $dsn"
                $resultDetails += "  - $dsn"
            }
        } else { $facts += '- 시스템 DSN: 레지스트리 키 미확인' }

        # 사용자 DSN 확인
        $userDsnRegPath = "HKCU:\SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources"
        if (Invoke-CiipCommand { Test-Path $userDsnRegPath } -Display "Test-Path $(ConvertTo-CiipArgument $userDsnRegPath)") {
            $userDSNs = Invoke-CiipCommand { Get-Item -Path $userDsnRegPath | Select-Object -ExpandProperty Property } -Display "Get-Item -Path $(ConvertTo-CiipArgument $userDsnRegPath) | Select-Object -ExpandProperty Property"
            $facts += "- 사용자 DSN: $($userDSNs.Count)개"
            $resultDetails += "사용자 DSN 수: $($userDSNs.Count)"
            foreach ($dsn in $userDSNs) {
                $facts += "- 사용자 DSN 이름: $dsn"
                $resultDetails += "  - $dsn"
            }
        } else { $facts += '- 사용자 DSN: 레지스트리 키 미확인' }
    }
    catch {
        $facts += "- ODBC 데이터소스: 확인 불가 ($($_.Exception.GetType().Name))"
        $resultDetails += "ODBC 데이터소스 확인 실패: $($_.Exception.Message)"
    }

    $inspection_summary = "ODBC/OLE-DB 데이터소스 확인이 필요합니다.`r`n`r`n"
    $inspection_summary += "확인 범위: 이 PowerShell 프로세스에서 보이는 시스템 DSN과 현재 사용자 DSN의 이름과 개수 (조회 실패는 확인 결과에 표시)`r`n"
    $inspection_summary += "미확인 범위: 비트 수가 다른 시스템 DSN(32비트/64비트), 다른 사용자의 DSN, 파일 DSN, ODBC 드라이버, OLE DB 공급자, 업무상 필요 여부`r`n`r`n"
    $inspection_summary += "수동 확인:`r`n"
    $inspection_summary += "1. ODBC 데이터 원본 관리자(32비트/64비트)에서 시스템 DSN과 드라이버 확인`r`n"
    $inspection_summary += "2. 사용하지 않는 데이터소스와 드라이버, OLE DB 공급자 확인`r`n"
    $inspection_summary += "   - 양호: 불필요한 ODBC/OLE-DB가 설치되지 않음`r`n"
    $inspection_summary += "   - 취약: 불필요한 ODBC/OLE-DB가 하나라도 설치됨`r`n`r`n"
    $inspection_summary += "조치 방법:`r`n"
    $inspection_summary += "- 불필요한 DSN 삭제`r`n"
    $inspection_summary += "- 사용하지 않는 ODBC 드라이버 제거`r`n`r`n"
    $inspection_summary += "확인 결과:`r`n"
    if ($resultDetails.Count -gt 0) {
        $inspection_summary += ($resultDetails -join "`r`n")
    } else {
        $inspection_summary += '시스템 DSN과 현재 사용자 DSN의 레지스트리 키를 찾지 못했습니다.'
    }

    $command_result = $facts -join "`n"

    $diagnosis_result = "MANUAL"
    $status = "수동진단"
}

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
