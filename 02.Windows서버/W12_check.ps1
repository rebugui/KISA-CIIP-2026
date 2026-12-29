

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : W-12
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 익명 SID/ 이름 변환 허용 해제
# @Description : 익명 SID/이름 변환 정책 적용 여부 점검으로 Administrator 이름 찾기 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-12"
$ITEM_NAME = "익명 SID/ 이름 변환 허용 해제"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check effective LSAAnonymousNameLookup policy
$tempFile = $null
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
try {
    $tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w12-" + [guid]::NewGuid() + ".inf")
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
        } elseif ($section -eq 'System Access' -and $line -match '^\s*LSAAnonymousNameLookup\s*=\s*(.*?)\s*$') {
            $values += $Matches[1]
        }
    }
    if ($values.Count -eq 0) { throw '내보낸 정책에서 LSAAnonymousNameLookup 설정을 찾지 못했습니다.' }
    if ($values.Count -gt 1) { throw '내보낸 정책에 LSAAnonymousNameLookup 설정이 여러 번 있습니다.' }
    if ($values[0] -notin @('0', '1')) { throw "LSAAnonymousNameLookup 값이 0 또는 1이 아닙니다: '$($values[0])'" }

    if ($values[0] -eq '0') {
        $finalResult = "GOOD"
        $summary = "'익명 SID/이름 변환 허용' 정책이 '사용 안 함'으로 설정됨"
        $status = "양호"
        $commandOutput = '- LSAAnonymousNameLookup: 0 (사용 안 함)'
    } else {
        $finalResult = "VULNERABLE"
        $summary = "'익명 SID/이름 변환 허용' 정책이 '사용'으로 설정됨 (보안 위협)"
        $status = "취약"
        $commandOutput = '- LSAAnonymousNameLookup: 1 (사용)'
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "'익명 SID/이름 변환 허용' 정책을 확인하지 못했습니다. 로컬 보안 정책의 보안 옵션에서 설정을 직접 확인하세요. 사유: $($_.Exception.Message)"
    $status = "수동진단"
    $commandOutput = '- LSAAnonymousNameLookup: 확인 불가'
} finally {
    # 이번 실행에서 만든 임시 파일만 삭제한다.
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = "익명 SID/ 이름 변환 정책을 '사용 안 함'으로 설정하여, SID(보안 식별자)를 사용하여 관리자 이름을 찾을 수 없도록하기 위함"
$threat = '해당 정책이 ''사용함''으로 설정될 경우 로컬 접근 권한이 있는 사용자가 잘 알려진 Administrator SID를 사용하여 Administrator 계정의 실제 이름을 알아낼 수 있으며 암호 추측 공격 위험이 존재함'
$criteria_good = '''익명 SID/ 이름 변환 허용''정책이''사용 안 함''으로 설정된 경우'
$criteria_bad = '''익명 SID/ 이름 변환 허용''정책이''사용''으로 설정된 경우'
$remediation = '''네트워크 액세스: 익명 SID/ 이름 변환 허용''정책''사용 안 함''설정'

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
