

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-02
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 비밀번호 관리 정책 설정
# @Description : 비밀번호의 최소 길이를 8자 이상으로 설정하고 암호 복잡성 정책을 적용하여 비밀번호 추측 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-02"
$ITEM_NAME = "비밀번호 관리 정책 설정"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
try {
$tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-pc02-" + [guid]::NewGuid() + ".inf")
$values = @{}
try {
    $commandExecuted = "& secedit /export /mergedpolicy /cfg $(ConvertTo-CiipArgument $tempFile) /areas SECURITYPOLICY /log $(ConvertTo-CiipArgument "$tempFile.log") /quiet"
    $null = Invoke-CiipCommand { & secedit /export /mergedpolicy /cfg $tempFile /areas SECURITYPOLICY /log "$tempFile.log" /quiet } -Display $commandExecuted -Native
    if ($LASTEXITCODE -ne 0) { throw "정책 내보내기 실패 ($LASTEXITCODE)" }
    $inSystemAccess = $false
    $readCommand = "Get-Content -LiteralPath $(ConvertTo-CiipArgument $tempFile) -ErrorAction Stop"
    foreach ($line in (Invoke-CiipCommand { Get-Content -LiteralPath $tempFile -ErrorAction Stop } -Display $readCommand)) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') {
            $inSystemAccess = $matches[1] -eq 'System Access'
        } elseif ($inSystemAccess -and $line -match '^\s*(MinimumPasswordLength|PasswordComplexity)\s*=\s*(.*?)\s*$') {
            $key = $matches[1]
            if ($values.ContainsKey($key)) { throw "중복된 정책 설정: $key" }
            $values[$key] = $matches[2]
        }
    }
    $commandOutput = '- 병합된 보안 정책: 읽기 완료'
} catch {
    $commandOutput = '- 병합된 보안 정책: 확인 불가'
    $values = @{}
}
if (-not $values.ContainsKey('MinimumPasswordLength')) {
    try {
        $out = Invoke-CiipCommand { net accounts 2>&1 } -Native | Out-String
        $code = $LASTEXITCODE
        $rows = @($out -split '\r?\n' | Where-Object { $_ -match '^\s*(Minimum password length|최소 암호 길이)\s*:' })
        if ($code -eq 0 -and $rows.Count -eq 1 -and $rows[0] -match ':\s*(\d+)\s*$') {
            $values.MinimumPasswordLength = $matches[1]
        }
    } catch { $commandOutput += "`n- 최소 암호 길이 보조 조회: 확인 불가" }
}
} finally { Stop-CiipWorkspace }
$length = 0
$hasLength = [int]::TryParse($values.MinimumPasswordLength, [ref]$length) -and $length -ge 0
$commandOutput += "`n- 최소 암호 길이: $(if ($hasLength) { "${length}자" } else { '확인 불가' })"
$commandOutput += "`n- 암호 복잡성: $(if ($values.PasswordComplexity -eq '1') { '활성' } elseif ($values.PasswordComplexity -eq '0') { '비활성' } else { '확인 불가' })"
# 정책을 지켜도 빈 암호가 허용된 계정은 예외가 되므로 계정별 설정을 함께 본다.
$accounts = @()
$openAccounts = @()
$accountsKnown = $false
try {
    try {
        $accounts = @(Invoke-CiipCommand { Get-LocalUser -ErrorAction Stop } -Fields Name,Enabled,PasswordRequired,PasswordLastSet,PrincipalSource)
    } catch {
        $accounts = @(Invoke-CiipCommand { Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop } -Fields Name,Disabled,PasswordRequired |
            ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $(if ($_.Disabled -is [bool]) { !$_.Disabled }); PasswordRequired = $_.PasswordRequired; PasswordLastSet = '확인 불가'; PrincipalSource = '확인 불가' } })
    }
    $accountsKnown = $accounts.Count -gt 0
    if (!$accounts.Count) { $commandOutput += "`n- 로컬 계정: 확인 불가 (조회 결과 없음)" }
    foreach ($account in $accounts) {
        if ($account.Enabled -isnot [bool] -or ($account.Enabled -and $account.PasswordRequired -isnot [bool])) { $accountsKnown = $false }
        if ($account.Enabled -eq $true -and $account.PasswordRequired -eq $false) { $openAccounts += $account.Name }
        $required = if ($account.PasswordRequired -isnot [bool]) { '확인 불가' } elseif ($account.PasswordRequired) { '예' } else { '아니요' }
        $lastSet = if ($null -eq $account.PasswordLastSet) { '없음 (빈 암호일 수 있음)' } elseif ($account.PasswordLastSet -is [datetime]) { $account.PasswordLastSet.ToString('yyyy-MM-dd HH:mm:ss') } else { $account.PasswordLastSet }
        $kind = switch ([string]$account.PrincipalSource) { 'Local' { '로컬 계정' }; 'MicrosoftAccount' { 'Microsoft 계정' }; '' { '확인 불가' }; default { $_ } }
        $commandOutput += "`n- 계정 $($account.Name): $(if ($account.Enabled -isnot [bool]) { '상태 확인 불가' } elseif ($account.Enabled) { '사용' } else { '사용 안 함' }), 암호 필요: $required, 마지막 암호 설정: $lastSet, 종류: $kind"
    }
} catch { $commandOutput += "`n- 로컬 계정: 확인 불가 (조회 실패)" }
$issues = @()
if ($hasLength -and $length -lt 8) { $issues += "최소 암호 길이 ${length}자 (8자 미만)" }
if ($values.PasswordComplexity -eq '0') { $issues += '암호 복잡성 정책 비활성화' }
if ($issues.Count) {
    $finalResult = 'VULNERABLE'
    $summary = '확인된 암호 정책 미준수: ' + ($issues -join ', ')
    $status = '취약'
} elseif ($hasLength -and $values.PasswordComplexity -eq '1' -and $openAccounts.Count) {
    $finalResult = 'MANUAL'
    $summary = "암호 정책은 기준을 충족하지만 암호가 필요 없도록 설정된 사용 중인 계정이 있습니다: $($openAccounts -join ', '). 이 계정에 실제로 암호가 설정되어 있는지 확인하세요."
    $status = '수동진단'
} elseif ($hasLength -and $values.PasswordComplexity -eq '1' -and !$accountsKnown) {
    $finalResult = 'MANUAL'
    $summary = '암호 정책은 기준을 충족하지만 계정별 암호 필요 여부를 확인하지 못했습니다. 암호 없이 사용하는 계정이 있는지 확인하세요.'
    $status = '수동진단'
} elseif ($hasLength -and $values.PasswordComplexity -eq '1') {
    $finalResult = 'GOOD'
    $summary = '최소 암호 길이 8자 이상 및 암호 복잡성 정책 활성화됨'
    $status = '양호'
} else {
    $finalResult = 'MANUAL'
    $summary = '유효한 보안 정책에서 최소 암호 길이와 복잡성 설정을 확인하세요.'
    $status = '수동진단'
}

# 2. 결과 저장
$purpose = '안전한 비밀번호 (*비밀번호 설정 기준 참고)를 사용함으로써 무차별 대입 공격, 사전 공격 등 비밀번호 탈취 목적의 공격에 대해 대비하기 위함'
$threat = '주기적으로 보안 패치를 적용하지 않을 경우, 버전 취약점을 이용한 공격 또는 새로운 공격에 대한 침해 사고가 발생할 수 있는 위험이 존재함'
$criteria_good = '복잡성을 만족하는 비밀번호 정책이 설정된 경우'
$criteria_bad = '비밀번호를 사용하지 않거나, 추측하기 쉬운 문자 조합으로 이루어진 짧은 자릿수의 비밀번호를 설정된 경우'
$remediation = '비밀번호 정책을 해당 기관의 보안 정책에 적합하게 설정'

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
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
