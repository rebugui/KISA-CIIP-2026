

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : W-14
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 원격터미널접속가능한사용자그룹제한
# @Description : 원격 터미널 접속 가능 사용자 그룹 제한 여부 점검으로 관리자 계정 분리
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\lib"
. "${LIB_DIR}\result_manager.ps1"

# Parameters
$ITEM_ID = "W-14"
$ITEM_NAME = "원격터미널접속가능한사용자그룹제한"
$SEVERITY = "중"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '실제 원격 로그온 권한, 관리자 분리 및 계정별 업무 필요성을 확인하십시오.'
$commandExecuted = 'Get-LocalGroupMember (S-1-5-32-555); secedit /export /areas USER_RIGHTS'
$policy = Join-Path ([IO.Path]::GetTempPath()) (([guid]::NewGuid().ToString('N')) + '.inf')
try {
    $group = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop
    $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if ($null -eq $computer.PartOfDomain) { throw 'Cannot determine policy scope' }
    $scope = @()
    if ($computer.PartOfDomain) { $scope = @('/mergedpolicy') }
    & secedit.exe /export @scope /cfg $policy /areas USER_RIGHTS /log "$policy.log" /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '원격 로그온 권한 정책 내보내기 실패' }
    $line = @(Get-Content -LiteralPath $policy -ErrorAction Stop | Where-Object { $_ -match '^\s*SeRemoteInteractiveLogonRight\s*=' })
    if ($line.Count -ne 1) { throw '원격 로그온 허용 정책을 확인할 수 없습니다.' }
    $rights = @(($line[0] -split '=',2)[1] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ })
    $other = @($rights | Where-Object { $_ -notin 'S-1-5-32-544','S-1-5-32-555' })
    $remoteGroupAllowed = 'S-1-5-32-555' -in $rights
    $commandOutput = "Remote Desktop Users: $($members.Name -join ', '); $($line[0])"
    if (!$other.Count -and (!$remoteGroupAllowed -or !$members.Count)) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '원격 로그온 허용 정책에서 별도 비관리자 계정에 대한 권한 부여 경로가 없습니다.'
    } elseif ($env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW -eq 'UNNECESSARY') {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '기관 검토에서 불필요한 원격 접속 권한을 확인했습니다.'
    } elseif ($env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW -eq 'APPROVED') {
        # Operator verified effective allow/deny rights, non-admin access, and business need.
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '기관 검토에서 별도 비관리자 계정의 유효 원격 권한과 모든 원격 계정의 업무 필요성을 확인했습니다.'
    }
} catch {
    $commandOutput = "진단 실패: $_"
} finally {
    Remove-Item -LiteralPath $policy,"$policy.log" -Force -ErrorAction SilentlyContinue
}

# 2. lib를 통한 결과 저장
$purpose = "비인가자의 원격 터미널 접속을 제한하기 위함"
$threat = "원격 터미널의 그룹이나 계정을 제한하지 않으면 임의의 사용자가 원격으로 접속하여 해당 서버에 정보를 변경하거나 정보가 유출될 위험이 존재함"
$criteria_good = "(관리자 계정을 제외한)원격 접속이 가능한 계정을 생성하여 타 사용자의 원격 접속을 제한하고, 원격 접속 사용자 그룹에 불필요한 계정이 등록되어 있지 않은 경우"
$criteria_bad = "(관리자 계정을 제외한)원격 접속이 가능한 별도의 계정이 존재하지 않는 경우"
$remediation = "관리자 계정과 이외의 계정을 생성, 권한을 제한 사용 설정"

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
