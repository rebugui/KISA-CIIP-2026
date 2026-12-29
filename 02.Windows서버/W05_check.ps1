

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : W-05
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 해독 가능한 암호화를 사용하여 암호 저장 해제
# @Description : 해독 가능한 암호화 사용 여부 점검으로 비밀번호 평문 저장 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-05"
$ITEM_NAME = "해독 가능한 암호화를 사용하여 암호 저장 해제"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check reversible encryption password storage
Start-CiipCommandLog
$tempFile = $null
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
try {
    $tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w05-" + [guid]::NewGuid() + ".inf")
    Invoke-CiipCommand { secedit /export /cfg $tempFile /log "$tempFile.log" 2>&1 } -Native `
        -Display "secedit /export /cfg $(ConvertTo-CiipArgument $tempFile) /log $(ConvertTo-CiipArgument "$tempFile.log") 2>&1" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "보안 정책 내보내기에 실패했습니다 (종료 코드 $LASTEXITCODE)." }
    if (-not (Test-Path -LiteralPath $tempFile -PathType Leaf)) { throw '내보낸 정책 파일이 없습니다.' }

    $section = ''
    $values = @()
    foreach ($line in (Invoke-CiipCommand { Get-Content -LiteralPath $tempFile -ErrorAction Stop } `
        -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $tempFile) -ErrorAction Stop")) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') {
            $section = $Matches[1]
        } elseif ($section -eq 'System Access' -and $line -match '^\s*ClearTextPassword\s*=\s*(.*?)\s*$') {
            $values += $Matches[1]
        }
    }
    if ($values.Count -eq 0) { throw '내보낸 정책에서 ClearTextPassword 설정을 찾지 못했습니다.' }
    if ($values.Count -gt 1) { throw '내보낸 정책에 ClearTextPassword 설정이 여러 번 있습니다.' }
    if ($values[0] -notin @('0', '1')) { throw "ClearTextPassword 값이 0 또는 1이 아닙니다: '$($values[0])'" }

    if ($values[0] -eq '0') {
        $finalResult = "GOOD"
        $summary = "해독 가능한 암호화를 사용하여 암호 저장 정책이 '사용 안 함'으로 설정됨"
        $status = "양호"
        $commandOutput = "- ClearTextPassword: 0 (사용 안 함)"
    } else {
        $finalResult = "VULNERABLE"
        $summary = "해독 가능한 암호화를 사용하여 암호 저장 정책이 '사용'으로 설정됨 (보안 심각 위협)"
        $status = "취약"
        $commandOutput = "- ClearTextPassword: 1 (사용)"
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "해독 가능한 암호화를 사용하여 암호 저장 정책을 확인하지 못했습니다. 로컬 보안 정책의 암호 정책에서 설정을 직접 확인하세요. 사유: $($_.Exception.Message)"
    $status = "수동진단"
    $commandOutput = '- ClearTextPassword: 확인 불가'
} finally {
    # 이번 실행에서 만든 임시 파일만 삭제한다.
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = '''해독 가능한 암호화를 사용하여 암호 저장'' 정책이 설정되어 사용자 계정 비밀번호가 해독 가능한 텍스트 형태로 저장되는 것을 차단하기 위함'
$threat = "위 정책이 설정된 경우 운영 체제에서 사용자 계정, 비밀번호를 입력받아 인증을 진행하는 응용 프로그램 프로토콜 지원 시 운영 체제는 사용자의 비밀번호를 해독 가능한 방식으로 저장하기 때문에, 노출된 계정에 대해 공격자가 비밀번호 복호화 공격으로 비밀번호를 획득하여 네트워크 리소스에 접근할 위험이 존재함"
$criteria_good = '''해독 가능한 암호화를 사용하여 암호 저장''정책이''사용 안 함''으로 설정된 경우'
$criteria_bad = '''해독 가능한 암호화를 사용하여 암호 저장''정책이''사용''으로 설정된 경우'
$remediation = '''해독 가능한 암호화를 사용하여 암호 저장''을''사용 안 함''으로 설정'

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
