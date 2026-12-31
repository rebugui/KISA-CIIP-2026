# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-49
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 원격 시스템에서 강제로 시스템 종료
# @Description : 원격 시스템 강제 종료 권한 제한으로 서비스 거부 공격 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-49"
$ITEM_NAME = "원격 시스템에서 강제로 시스템 종료"
$SEVERITY = "상"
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

$commandExecuted = '실행 없음: 도메인 가입 여부 조회 전 중단'
$tempFile = Join-Path $script:CiipWorkspace.Path ("ciip-w49-" + [guid]::NewGuid() + ".inf")
try {
    $computer = if (Get-Command Get-CimInstance -ErrorAction SilentlyContinue) {
        Invoke-CiipCommand { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain
    } else {
        Invoke-CiipCommand { Get-WmiObject Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain
    }
    if ($computer.PartOfDomain -isnot [bool]) { throw '도메인 가입 여부 확인 필요' }
    $exportArgs = @('/export', '/cfg', $tempFile, '/areas', 'USER_RIGHTS', '/log', "$tempFile.log", '/quiet')
    if ($computer.PartOfDomain) {
        $exportArgs += '/mergedpolicy'
    }
    $displayArgs = @($exportArgs | ForEach-Object { ConvertTo-CiipArgument $_ })
    $null = Invoke-CiipCommand { & secedit @exportArgs } -Display "& secedit $($displayArgs -join ' ')" -Native
    if ($LASTEXITCODE -ne 0) { throw "정책 내보내기 실패 ($LASTEXITCODE)" }
    # The whole exported policy stays in the raw output.
    $null = Invoke-CiipCommand { Get-Content -LiteralPath $tempFile -ErrorAction SilentlyContinue } `
        -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $tempFile) -ErrorAction SilentlyContinue"
    $pattern = '^\s*SeRemoteShutdownPrivilege\s*=\s*(.*?)\s*$'
    $rows = @(Invoke-CiipCommand { Select-String -LiteralPath $tempFile -Pattern $pattern } `
        -Display "Select-String -LiteralPath $(ConvertTo-CiipArgument $tempFile) -Pattern $(ConvertTo-CiipArgument $pattern)" `
        -Fields Path,LineNumber,Line)
    if ($rows.Count -ne 1) { throw '권한 할당 정책 행을 확인할 수 없습니다.' }
    $assignment = $rows[0].Matches[0].Groups[1].Value
    if (-not $assignment) { throw '권한 할당 목록이 비어 있습니다.' }
    $unknown = $false
    $other = $false
    foreach ($principal in $assignment.Split(',')) {
        $account = $principal.Trim()
        try {
            if ($account -match '^\*?(S-\d+(?:-\d+)+)$') {
                $sid = New-Object System.Security.Principal.SecurityIdentifier($Matches[1])
            } else {
                $identity = New-Object System.Security.Principal.NTAccount($account)
                $sid = Invoke-CiipCommand { $identity.Translate([System.Security.Principal.SecurityIdentifier]) } -Fields Value
            }
            if ($sid.Value -ne 'S-1-5-32-544') { $other = $true }
        } catch {
            $unknown = $true
        }
    }
    $commandOutput = "- SeRemoteShutdownPrivilege: $assignment"
    if ($other) {
        $finalResult = 'VULNERABLE'
        $summary = 'Administrators 외 계정 또는 그룹에 원격 종료 권한이 있습니다.'
        $status = '취약'
    } elseif ($unknown) {
        $finalResult = 'MANUAL'
        $summary = '권한이 부여된 계정의 SID를 확인하십시오.'
        $status = '수동진단'
    } else {
        $finalResult = 'GOOD'
        $summary = 'Administrators 그룹에만 원격 종료 권한이 있습니다.'
        $status = '양호'
    }
} catch {
    $finalResult = 'MANUAL'
    $summary = '원격 종료 권한의 유효 정책을 확인하십시오.'
    $status = '수동진단'
    $commandOutput = '- SeRemoteShutdownPrivilege: 확인 불가'
} finally {
    Stop-CiipWorkspace
}

# 2. lib를 통한 결과 저장
$purpose = "원격에서 네트워크를 통하여 운영 체제를 종료할 수 있는 사용자나 그룹을 설정하여 특정 사용자만 시스템 종료를 허용하기 위함"
$threat = "원격 시스템 강제 종료 설정이 부적절한 경우 서비스 거부 공격 등에 악용될 위험이 존재함"
$criteria_good = '''원격 시스템에서 강제로 시스템 종료''정책에''Administrators''만 존재하는 경우'
$criteria_bad = '''원격 시스템에서 강제로 시스템 종료''정책에''Administrators''외 다른 계정 및 그룹이 존재하는 경우'
$remediation = '''원격 시스템에서 강제로 시스템 종료''정책에''Administrators''외 다른 계정 및 그룹 제거'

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
