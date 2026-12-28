

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-14
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 원격터미널 접속 가능한 사용자 그룹 제한
# @Description : 원격 터미널 접속 가능 사용자 그룹 제한 여부 점검으로 관리자 계정 분리
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-14"
$ITEM_NAME = "원격터미널 접속 가능한 사용자 그룹 제한"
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
$commandExecuted = '실행 없음: 그룹 조회 전 중단'
$policy = Join-Path ([IO.Path]::GetTempPath()) (([guid]::NewGuid().ToString('N')) + '.inf')
try {
    $commandExecuted = "Get-LocalGroup -SID 'S-1-5-32-555'"
    $group = Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop
    $commandExecuted += "; Get-LocalGroupMember -Group '$($group.Name)'"
    $members = @(Get-LocalGroupMember -Group $group -ErrorAction Stop)
    $commandExecuted += '; Get-CimInstance Win32_ComputerSystem'
    $computer = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if ($null -eq $computer.PartOfDomain) { throw 'Cannot determine policy scope' }
    $scope = @()
    if ($computer.PartOfDomain) { $scope = @('/mergedpolicy') }
    $commandExecuted += "; secedit.exe $((@('/export') + $scope) -join ' ') /cfg '$policy' /areas USER_RIGHTS /log '$policy.log' /quiet"
    & secedit.exe /export @scope /cfg $policy /areas USER_RIGHTS /log "$policy.log" /quiet | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '원격 로그온 권한 정책 내보내기 실패' }
    $commandExecuted += "; Get-Content -LiteralPath '$policy' (SeRemoteInteractiveLogonRight)"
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
    }
} catch {
    $commandOutput = "진단 실패: $_"
} finally {
    Remove-Item -LiteralPath $policy,"$policy.log" -Force -ErrorAction SilentlyContinue
}

if ($env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW -in 'APPROVED','UNNECESSARY') {
    $commandOutput += "`n담당자 진술(CIIP_WINDOWS_REMOTE_ACCESS_REVIEW): $env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW (유효 권한·업무 승인 증적 대조 필요)"
}

# TermService 중지 확인 시 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
$rdpState = $null
try {
    $rdp = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop)
    if ($rdp.Count -eq 1) {
        $rdpState = [string]$rdp[0].State
        $rdpEvidence = "TermService State=$rdpState, StartMode=$($rdp[0].StartMode)"
    } else {
        $rdpEvidence = "TermService 조회 결과 $($rdp.Count)건 (상태 미확인)"
    }
} catch { $rdpEvidence = "TermService 조회 실패: $($_.Exception.Message)" }
if ($rdpState -eq 'Stopped') {
    $finalResult = 'N/A'
    $status = 'N/A'
    $summary = '원격 데스크톱 서비스(TermService)가 중지되어 있어 해당 없음입니다.'
} elseif ($rdpState -ne 'Running') {
    $rdpEvidence += "`n설정 점검 결과(참고): $status - $summary"
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '원격 데스크톱 서비스(TermService)의 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요.'
}
$commandOutput = "$commandOutput`n$rdpEvidence"
$commandExecuted += '; Get-CimInstance -ClassName Win32_Service -Filter "Name=''TermService''"'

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
