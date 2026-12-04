# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-17
# ============================================================================
# [점검 항목 상세]
# @ID          : All
# @Category    : Windows Server (윈도우 서버)
# @Platform    : Windows Server
# @Severity    : 중
# @Title       : 모든 Windows 서버 점검 스크립트 실행
# @Description : Windows Server 모든 점검 항목을 실행하는 스크립트 (PowerShell 형식)
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "KISA-CIIP-2026 Vulnerability Assessment Scripts" -ForegroundColor Cyan
Write-Host "Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved." -ForegroundColor Cyan
Write-Host "Version: 1.0.0" -ForegroundColor Cyan
Write-Host "Last Updated: 2026-01-17" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""

$ErrorActionPreference = 'Continue'

# 스크립트 디렉토리 설정
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path

# 결과 저장 및 출력
. (Join-Path $PSScriptRoot "lib/batch-report.ps1")

# ============================================================================
# 전체 진단 설정
# ============================================================================
$CATEGORY = "Windows 서버"
$PLATFORM = "Windows"
$TOTAL_ITEMS = 64  # W-01~W-64

# 결과 저장 배열
$RESULTS_JSON = @()
$failedCount = 0

# 진단 항목 목록 (W-01~W-64)
$DIAGNOSIS_ITEMS = 1..64 | ForEach-Object { "W-{0:D2}" -f $_ }

# ============================================================================
# 진단 실행 함수 (PowerShell run_all 패턴)
# ============================================================================

# 단일 항목 진단 실행
function Run-SingleCheck {
    param([string]$ItemId)

    $scriptFile = Join-Path $SCRIPT_DIR (($ItemId -replace '-', '') + '_check.ps1')
    $previousMode = $env:WS_RUNALL_MODE
    $env:WS_RUNALL_MODE = "1"
    try {
        $record = Get-RunallCheckResult -Path $scriptFile -ItemId $ItemId
    }
    finally {
        if ($null -eq $previousMode) {
            Remove-Item Env:WS_RUNALL_MODE -ErrorAction SilentlyContinue
        }
        else {
            $env:WS_RUNALL_MODE = $previousMode
        }
    }

    $json = $record | ConvertTo-Json -Depth 10
    $script:RESULTS_JSON += $json
    Write-Host "진단 항목 ${ItemId} $($record.item_name)"
    Write-Host $record.inspection.summary
    Write-Host "  > 진단 완료 $($record.final_result)"
    return ($record.final_result -ne "ERROR")
}

# ============================================================================
# 메인 실행
# ============================================================================

Write-Host "===================================================================" -ForegroundColor Cyan
Write-Host "KISA 취약점 진단 시스템 - 전체 항목 일괄 진단" -ForegroundColor Cyan
Write-Host "===================================================================" -ForegroundColor Cyan
Write-Host "카테고리: ${CATEGORY}"
Write-Host "플랫폼: ${PLATFORM}"
Write-Host "진단 항목: $($DIAGNOSIS_ITEMS -join ' ')"
Write-Host "===================================================================" -ForegroundColor Cyan
Write-Host ""

# 디스크 공간 확인 (함수가 있다면 호출)
if (Get-Command Check-DiskSpace -ErrorAction SilentlyContinue) {
    Check-DiskSpace
}

# 텍스트 파일 초기화 (result_manager.ps1 함수 사용)
$Script:RUN_TIMESTAMP = (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + [guid]::NewGuid().ToString("N")
$Script:TXT_FILE = Initialize-RunallTextFile -Category $CATEGORY -Platform $PLATFORM -ScriptDir $SCRIPT_DIR -RunTimestamp $Script:RUN_TIMESTAMP

# 진단 시작 시간
$startTime = Get-Date

# 각 항목 진단 실행
$current = 0
foreach ($itemId in $DIAGNOSIS_ITEMS) {
    $current++

    if (-not (Run-SingleCheck -ItemId $itemId)) {
        $failedCount++
        Write-Host "[WARN] ${itemId} 진단 실패" -ForegroundColor Yellow
    }
}

$script:EvidenceInputEnded = $false
for ($index = 0; $index -lt $RESULTS_JSON.Count; $index++) {
    $record = $RESULTS_JSON[$index] | ConvertFrom-Json
    if ($record.final_result -eq "MANUAL" -and -not $script:EvidenceInputEnded) {
        $statement = Read-OperatorStatement $record.item_id $record.inspection.summary
        $record | Add-Member -Force -NotePropertyName operator_statement -NotePropertyValue $statement
        $RESULTS_JSON[$index] = $record | ConvertTo-Json -Depth 10
    }
    Append-RunallTextResult -JsonObj $RESULTS_JSON[$index] -TxtFile $Script:TXT_FILE
    if ($record.operator_statement) {
        Add-Content -LiteralPath $Script:TXT_FILE -Encoding UTF8 -Value ("담당자 진술: " + $record.operator_statement)
    }
}

# 진단 종료 시간
$endTime = Get-Date
$totalDuration = ($endTime - $startTime).TotalSeconds

Write-Host ""
Write-Host "===================================================================" -ForegroundColor Magenta
Write-Host "전체 진단 완료" -ForegroundColor Magenta
Write-Host "===================================================================" -ForegroundColor Magenta
Write-Host "총 소요 시간: $([int]$totalDuration)초 ($([int]($totalDuration / 60))분)"
Write-Host "진단 항목: ${TOTAL_ITEMS}개"
Write-Host "===================================================================" -ForegroundColor Magenta
Write-Host ""

# 통합 결과 파일 생성 (result_manager.ps1 함수 사용)
New-RunallAggregatedResults `
    -Category $CATEGORY `
    -Platform $PLATFORM `
    -ScriptDir $SCRIPT_DIR `
    -TotalItems $TOTAL_ITEMS `
    -ResultsJson $RESULTS_JSON -RunTimestamp $Script:RUN_TIMESTAMP

Write-Host ""
Write-Host "[완료] 전체 진단 완료" -ForegroundColor Green
Write-Host ""

if ($failedCount) { exit 1 }
exit 0
