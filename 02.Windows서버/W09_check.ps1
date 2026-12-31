

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-09
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호 관리 정책 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-09"
$ITEM_NAME = "비밀번호 관리 정책 설정"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

Start-CiipCommandLog
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
$tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w09-" + [guid]::NewGuid() + ".inf")
try {
    $commandExecuted = "secedit /export /cfg $(ConvertTo-CiipArgument $tempFile) /areas SECURITYPOLICY /log $(ConvertTo-CiipArgument "$tempFile.log") /quiet"
    $null = Invoke-CiipCommand { & secedit /export /cfg $tempFile /areas SECURITYPOLICY /log "$tempFile.log" /quiet } -Native -Display $commandExecuted
    if ($LASTEXITCODE -ne 0) { throw "정책 내보내기 실패 ($LASTEXITCODE)" }
    $settings = @{}
    $inSystemAccess = $false
    foreach ($line in (Invoke-CiipCommand { Get-Content -LiteralPath $tempFile -ErrorAction Stop } `
        -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $tempFile) -ErrorAction Stop")) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') {
            $inSystemAccess = $Matches[1] -eq 'System Access'
        } elseif ($inSystemAccess -and $line -match '^\s*(PasswordComplexity|MinimumPasswordLength|MinimumPasswordAge|MaximumPasswordAge|PasswordHistorySize)\s*=\s*(.*?)\s*$') {
            $name = $Matches[1]
            if ($settings.ContainsKey($name)) { throw "중복된 정책 설정: $name" }
            $settings[$name] = $Matches[2]
        }
    }
    $issues = @()
    $evidence = @()
    $unknown = $false
    foreach ($name in 'PasswordComplexity','MinimumPasswordLength','MinimumPasswordAge','MaximumPasswordAge','PasswordHistorySize') {
        $value = 0
        if (-not [int]::TryParse($settings[$name], [ref]$value) -or
            ($value -lt 0 -and -not ($name -eq 'MaximumPasswordAge' -and $value -eq -1)) -or
            ($name -eq 'PasswordComplexity' -and $value -notin @(0,1))) {
            $unknown = $true
            $evidence += "- ${name}: 확인 불가"
            continue
        }
        $evidence += "- ${name}: $value"
        $compliant = switch ($name) {
            'PasswordComplexity'    { $value -eq 1 }
            'MinimumPasswordLength' { $value -ge 8 }
            'MinimumPasswordAge'    { $value -ge 1 }
            'MaximumPasswordAge'    { $value -ge 1 -and $value -le 90 }
            'PasswordHistorySize'   { $value -ge 4 }
        }
        if (-not $compliant) { $issues += $name }
    }
    $commandOutput = $evidence -join "`n"
    if ($issues.Count) {
        $finalResult = 'VULNERABLE'
        $summary = '서버 암호 정책 미충족: ' + ($issues -join ', ')
        $status = '취약'
    } elseif ($unknown) {
        $finalResult = 'MANUAL'
        $summary = '누락되었거나 해석할 수 없는 암호 정책값을 확인하십시오.'
        $status = '수동진단'
    } else {
        $finalResult = 'GOOD'
        $summary = '서버 암호 정책에서 복잡성·길이·사용 기간·최근 암호 기억 기준을 충족합니다.'
        $status = '양호'
    }
} catch {
    $finalResult = 'MANUAL'
    $summary = '서버 암호 정책 내보내기 결과를 확인하십시오.'
    $status = '수동진단'
    $commandOutput = '- 서버 암호 정책: 확인 불가 (내보내기 또는 판독 실패)'
} finally {
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = "비밀번호 설정 시 복잡성, 최소 비밀번호 길이, 최대/최소 사용 기간을 만족하도록함"
$threat = "사용자 비밀번호 관리 정책 설정을 만족하지 못하면 무차별 대입 공격(Brute Force Attack)이나 비밀번호 추측 공격(Password GuessingAttack)에 쉽게 크랙될 위험이 존재함"
$criteria_good = "계정 비밀번호 관리 정책이 모두 적용된 경우"
$criteria_bad = "계정 비밀번호 관리 정책이 모두 적용되어 있지 않은 경우"
$remediation = "비밀번호 복잡성, 최소 비밀번호 길이, 최대/최소 사용 기간을 기준에 맞게 설정"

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
