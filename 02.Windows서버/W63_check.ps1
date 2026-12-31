# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-63
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 도메인 컨트롤러-사용자의 시간 동기화
# @Description : Kerberos 시간 동기화 설정으로 재전송 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-63"
$ITEM_NAME = "도메인 컨트롤러-사용자의 시간 동기화"
$SEVERITY = "중"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check Kerberos MaxClockSkew setting
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "도메인에 적용된 Kerberos 정책에서 컴퓨터 시계 동기화 최대 허용 오차를 확인하십시오."
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
$tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w63-" + [guid]::NewGuid() + ".inf")
try {
    $commandExecuted = "& secedit /export /cfg $(ConvertTo-CiipArgument $tempFile) /areas SECURITYPOLICY /mergedpolicy /log $(ConvertTo-CiipArgument "$tempFile.log") /quiet"
    $null = Invoke-CiipCommand { & secedit /export /cfg $tempFile /areas SECURITYPOLICY /mergedpolicy /log "$tempFile.log" /quiet } -Display $commandExecuted -Native
    if ($LASTEXITCODE -ne 0) { throw "정책 내보내기 실패 ($LASTEXITCODE)" }
    $values = @()
    $inKerberos = $false
    $readCommand = "Get-Content -LiteralPath $(ConvertTo-CiipArgument $tempFile) -ErrorAction Stop"
    foreach ($line in (Invoke-CiipCommand { Get-Content -LiteralPath $tempFile -ErrorAction Stop } -Display $readCommand)) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') {
            $inKerberos = $Matches[1] -eq 'Kerberos Policy'
        } elseif ($inKerberos -and $line -match '^\s*MaxClockSkew\s*=\s*(.*?)\s*$') {
            $values += $Matches[1]
        }
    }
    $minutes = 0
    if ($values.Count -ne 1 -or -not [int]::TryParse($values[0], [ref]$minutes) -or $minutes -lt 1 -or $minutes -gt 99999) {
        $commandOutput = "- MaxClockSkew: 확인 불가 (일치 항목 $($values.Count)개, 유효한 단일 값 없음)"
    } else {
        $commandOutput = "- MaxClockSkew: ${minutes}분"
        if ($minutes -le 5) {
            $finalResult = "GOOD"
            $summary = "컴퓨터 시계 동기화 최대 허용 오차가 5분 이하로 설정됨"
            $status = "양호"
        } else {
            $finalResult = "VULNERABLE"
            $summary = "컴퓨터 시계 동기화 최대 허용 오차가 5분 초과로 설정됨"
            $status = "취약"
        }
    }
} catch {
    $commandOutput = '- MaxClockSkew: 확인 불가 (정책 조회 실패)'
} finally {
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = "이 설정은 Kerberos가 클라이언트 시계의 시간과 서버 시계의 시간 사이에서 허용되는 최대 시간 차이(분)를 결정하는 동시에 두 시계의 동기를 고려하여, 재전송 공격을 방지하기 위함"
$threat = "Replay Attack 이란 프로토콜 상 메시지를 복사한 후 재전송함으로써 승인된 사용자로 오인하게 만들어 내부 침입 및 정보 유출 위험이 존재함"
$criteria_good = "컴퓨터 시계 동기화 최대 허용 오차 값이 5분 이하인 경우"
$criteria_bad = "컴퓨터 시계 동기화 최대 허용 오차 값이 5분 초과인 경우"
$remediation = "Kerberos 사용 시 컴퓨터 시계 동기화 최대 허용 오차 값 5분 이하로 설정"

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
} catch { $commandOutput += "`n- 참고 추가 조회: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
