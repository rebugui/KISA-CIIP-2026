

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : W-11
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 로컬 로그 온 허용
# @Description : 불필요한 계정의 로컬 로그온 허용 여부 점검으로 비인가자의 불법적 시스템 로컬 접근 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-11"
$ITEM_NAME = "로컬 로그 온 허용"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check local logon allowed users
Start-CiipCommandLog
$tempFile = $null
$commandExecuted = '실행 없음: 정책 내보내기 전 중단'
try {
    $tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w11-" + [guid]::NewGuid() + ".inf")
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
        } elseif ($section -eq 'Privilege Rights' -and $line -match '^\s*SeInteractiveLogonRight\s*=\s*(.*?)\s*$') {
            $values += $Matches[1]
        }
    }
    if ($values.Count -eq 0) { throw '내보낸 정책에서 SeInteractiveLogonRight 설정을 찾지 못했습니다.' }
    if ($values.Count -gt 1) { throw '내보낸 정책에 SeInteractiveLogonRight 설정이 여러 번 있습니다.' }
    $allowedSIDs = @($values[0] -split ',' | ForEach-Object { $_.Trim() })
    if ($allowedSIDs -contains '') { throw 'SeInteractiveLogonRight 값이나 목록의 일부가 비어 있습니다.' }

    # 가이드 허용 계정은 Administrators(S-1-5-32-544)와 IUSR(S-1-5-17, NT AUTHORITY\IUSR, IUSR_<컴퓨터이름>)이다.
    # IUSR_ 계정은 이 컴퓨터 이름과 일치하는 것만 허용하고, 그 밖의 IUSR_ 계정은 수동 확인한다.
    $iusrPattern = '^(\*S-1-5-17|NT AUTHORITY\\IUSR)$'
    if ($env:COMPUTERNAME) { $iusrPattern += '|^IUSR_' + [regex]::Escape($env:COMPUTERNAME) + '$' }
    $builtinAllowed = @('*S-1-5-32-544', '*S-1-5-19')
    $extraSIDs = @($allowedSIDs | Where-Object { $_ -notin $builtinAllowed -and $_ -notmatch $iusrPattern -and $_ -notmatch '(^IUSR(_[^\\]*)?|\\IUSR(_[^\\]+)?)$' -and $_ -notmatch '^\*S-1-5-21' })
    # S-1-5-19는 IUSR가 아니며 S-1-5-21 계정과 그룹은 이름과 용도를 확인하지 않으므로 양호의 근거가 될 수 없다.
    $unverifiedSIDs = @($allowedSIDs | Where-Object { $_ -ne '*S-1-5-32-544' -and $_ -notmatch $iusrPattern })

    if ($extraSIDs.Count -gt 0) {
        $finalResult = "VULNERABLE"
        $extraUsersList = $extraSIDs -join ', '
        $summary = "로컬 로그온 허용 정책에 추가 계정 존재: $extraUsersList"
        $status = "취약"
        $commandOutput = "- SeInteractiveLogonRight: $($allowedSIDs -join ', ')`n- 추가 계정: $extraUsersList"
    } elseif ($unverifiedSIDs.Count -gt 0) {
        $finalResult = "MANUAL"
        $summary = "로컬 로그온 허용 정책에 자동으로 판정할 수 없는 계정 또는 그룹이 있습니다: $($unverifiedSIDs -join ', '). 로컬 보안 정책 원본에서 이름을 확인하고 Administrators, IUSR_ 외 계정이나 그룹인지 확인하세요."
        $status = "수동진단"
        $commandOutput = "- SeInteractiveLogonRight: $($allowedSIDs -join ', ')"
    } else {
        $finalResult = "GOOD"
        $summary = "로컬 로그온 허용 정책에 Administrators만 존재"
        if (@($allowedSIDs | Where-Object { $_ -match $iusrPattern }).Count -gt 0) {
            $summary = "로컬 로그온 허용 정책에 Administrators, IUSR 외 다른 계정 없음"
        }
        $status = "양호"
        $commandOutput = "- SeInteractiveLogonRight: $($allowedSIDs -join ', ')"
    }


} catch {
    $finalResult = "MANUAL"
    $summary = "로컬 로그온 허용 정책을 확인하지 못했습니다. 로컬 보안 정책의 사용자 권한 할당에서 설정을 직접 확인하세요. 사유: $($_.Exception.Message)"
    $status = "수동진단"
    $commandOutput = '- SeInteractiveLogonRight: 확인 불가'
} finally {
    # 이번 실행에서 만든 임시 파일만 삭제한다.
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = "불필요한 계정에 로컬 로그온이 허용될 경우를 찾아 비인가자의 불법적인 시스템 로컬 접근을 차단하고자함"
$threat = "불필요한 사용자에게 로컬 로그온이 허용될 경우 비인가자를 통한 권한 상승을 위한 악성 코드 실행 위험이 존재함"
$criteria_good = "로컬 로그온 허용 정책에 Administrators,IUSR _만 존재하는 경우"
$criteria_bad = "로컬 로그 온 허용 정책에 Administrators,IUSR _외 다른 계정 및 그룹이 존재하는 경우"
$remediation = "Administrators,IUSR _외 다른 계정 및 그룹의 로컬 로그온 제한"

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
