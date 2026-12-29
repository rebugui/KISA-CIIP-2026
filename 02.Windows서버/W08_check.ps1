

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-08
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 계정 잠금 기간 설정
# @Description : 계정 잠금 기간 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-08"
$ITEM_NAME = "계정 잠금 기간 설정"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check account lockout duration and reset time
Start-CiipCommandLog
$commandExecuted = ''
try {
    $output = Invoke-CiipCommand { net accounts 2>&1 } -Native | Out-String
    $durationRows = [regex]::Matches($output, '(?im)^[ \t]*(?:Lockout[ \t]*duration|잠금 기간)(?:[ \t]*\([^\r\n:]*\))?[ \t]*:[ \t]*(\d+)[ \t]*\r?$')
    $resetRows = [regex]::Matches($output, '(?im)^[ \t]*(?:Lockout observation window|ResetTime|잠금 카운터 재설정(?: 시간)?)(?:[ \t]*\([^\r\n:]*\))?[ \t]*:[ \t]*(\d+)[ \t]*\r?$')
    if ($LASTEXITCODE -ne 0) { throw '계정 잠금 정책 조회 명령이 실패했습니다.' }
    $parsed = 0
    $duration = if ($durationRows.Count -eq 1 -and [int]::TryParse($durationRows[0].Groups[1].Value, [ref]$parsed)) { $parsed } else { $null }
    $reset = if ($resetRows.Count -eq 1 -and [int]::TryParse($resetRows[0].Groups[1].Value, [ref]$parsed)) { $parsed } else { $null }
    $durationShown = if ($null -ne $duration) { "${duration}분" } else { '확인 불가' }
    $resetShown = if ($null -ne $reset) { "${reset}분" } else { '확인 불가' }
    $commandOutput = "- 계정 잠금 기간: $durationShown`n- 잠금 카운터 재설정 시간: $resetShown"

    if (($null -ne $duration -and $duration -lt 60) -or ($null -ne $reset -and $reset -lt 60)) {
        $finalResult = "VULNERABLE"
        $summary = "확인된 계정 잠금 기간 또는 잠금 카운터 재설정 시간이 60분 미만입니다. 확인하지 못한 값은 별도로 대조하세요."
        $status = "취약"
    } elseif ($null -eq $duration -or $null -eq $reset) {
        $finalResult = "MANUAL"
        $summary = "계정 잠금 기간 또는 잠금 카운터 재설정 시간을 확인하지 못했습니다. 확인한 값과 미확인 값을 구분해 정책을 대조하세요."
        $status = "수동진단"
    } else {
        $finalResult = "GOOD"
        $summary = "계정 잠금 기간 및 잠금 카운터 재설정 시간이 60분 이상으로 적절히 설정됨"
        $status = "양호"
    }


} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = "- 계정 잠금 기간: 확인 불가`n- 잠금 카운터 재설정 시간: 확인 불가"
}

# 2. lib를 통한 결과 저장
$purpose = "로그인 실패 임계값 초과 시 일정 시간 동안 계정 잠금을 실시하여 공격자의 자유로운 비밀번호 유추 공격을 차단하기 위함"
$threat = "로그인 실패 시 일정 시간 동안 계정 잠금을 하지 않은 경우, 공격자의 자동화된 비밀번호 추측 공격이 가능하여, 사용자 계정의 비밀번호 정보가 유출될 위험이 존재함"
$criteria_good = '''계정 잠금 기간''및''계정 잠금 기간 원래대로 설정 기간''이 60분 이상으로 설정된 경우'
$criteria_bad = '''계정 잠금 기간'' 및''잠금 기간 원래대로 설정 기간''이 설정되지 않거나 60분 미만으로 설정된 경우'
$remediation = '''계정 잠금 기간''및''잠금 기간 원래대로 설정 기간''60분 이상으로 설정'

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
