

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
Start-CiipCommandLog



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
try {
$policy = Join-Path $script:CiipWorkspace.Path (([guid]::NewGuid().ToString('N')) + '.inf')
try {
    $group = Invoke-CiipCommand { Get-LocalGroup -SID 'S-1-5-32-555' -ErrorAction Stop }
    $groupName = if ($group.Name) { $group.Name } else { [string]$group }
    $members = @(Invoke-CiipCommand { Get-LocalGroupMember -Group $group -ErrorAction Stop } `
        -Display "Get-LocalGroupMember -Group $(ConvertTo-CiipArgument $groupName) -ErrorAction Stop")
    $computer = Invoke-CiipCommand { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain
    if ($null -eq $computer.PartOfDomain) { throw 'Cannot determine policy scope' }
    $scope = @()
    if ($computer.PartOfDomain) { $scope = @('/mergedpolicy') }
    $exportArgs = (@('/export') + $scope) -join ' '
    Invoke-CiipCommand { & secedit.exe /export @scope /cfg $policy /areas USER_RIGHTS /log "$policy.log" /quiet } -Native `
        -Display "secedit.exe $exportArgs /cfg $(ConvertTo-CiipArgument $policy) /areas USER_RIGHTS /log $(ConvertTo-CiipArgument "$policy.log") /quiet" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw '원격 로그온 권한 정책 내보내기 실패' }
    $line = @(Invoke-CiipCommand { Get-Content -LiteralPath $policy -ErrorAction Stop } `
        -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $policy) -ErrorAction Stop" |
        Where-Object { $_ -match '^\s*SeRemoteInteractiveLogonRight\s*=' })
    if ($line.Count -ne 1) { throw '원격 로그온 허용 정책을 확인할 수 없습니다.' }
    $rights = @(($line[0] -split '=',2)[1] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ })
    $other = @($rights | Where-Object { $_ -notin 'S-1-5-32-544','S-1-5-32-555' })
    $remoteGroupAllowed = 'S-1-5-32-555' -in $rights
    $memberNames = if ($members.Count) { $members.Name -join ', ' } else { '없음' }
    $commandOutput = "- Remote Desktop Users 구성원: $memberNames`n- SeRemoteInteractiveLogonRight: $($rights -join ', ')"
    if (!$other.Count -and (!$remoteGroupAllowed -or !$members.Count)) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '원격 로그온 허용 정책에서 별도 비관리자 계정에 대한 권한 부여 경로가 없습니다.'
    }
} catch {
    $commandOutput = '- 원격 로그온 권한: 확인 불가'
}

if ($env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW -in 'APPROVED','UNNECESSARY') {
    $commandOutput += "`n- 원격 접속 검토(담당자 진술): $env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW"
} elseif ($env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW) {
    $commandOutput += "`n- 원격 접속 검토(담당자 진술): $env:CIIP_WINDOWS_REMOTE_ACCESS_REVIEW (형식 오류)"
}

# 가이드에는 원격 접속을 쓰지 않는 서버의 예외가 없으므로 연결 허용 여부는 판정하지 않고 표시한다. 정책 값이 로컬 값보다 우선한다.
try {
    $deny = (Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop }).fDenyTSConnections
    $denyPolicy = $null
    try {
        $denyPolicy = (Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction Stop }).fDenyTSConnections
    } catch [System.Management.Automation.ItemNotFoundException] { }
    $denySource = '시스템 설정'
    if ($null -ne $denyPolicy) { $deny = $denyPolicy; $denySource = '그룹 정책' }
    if ($deny -isnot [int] -or $deny -notin 0,1) { throw 'fDenyTSConnections 값을 확인할 수 없습니다.' }
    $commandOutput += "`n- 원격 데스크톱 연결(판정 제외): $(if ($deny -eq 1) { '꺼짐' } else { '허용' }) (fDenyTSConnections $deny, $denySource)"
    if ($deny -eq 1 -and $finalResult -eq 'VULNERABLE') { $summary += ' 원격 데스크톱 연결은 꺼져 있습니다.' }
} catch { $commandOutput += "`n- 원격 데스크톱 연결(판정 제외): 확인 불가" }

# TermService 중지 확인 시 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
$rdpState = $null
try {
    $rdp = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop } -Fields State,StartMode)
    if ($rdp.Count -eq 1) {
        $rdpState = [string]$rdp[0].State
        $rdpEvidence = "- TermService 상태: $rdpState`n- TermService 시작 방식: $($rdp[0].StartMode)"
    } else {
        $rdpEvidence = "- TermService 상태: 확인 불가 (조회 $($rdp.Count)건)"
    }
} catch { $rdpEvidence = '- TermService 상태: 확인 불가' }
if ($rdpState -eq 'Stopped') {
    $finalResult = 'N/A'
    $status = 'N/A'
    $summary = '원격 데스크톱 서비스(TermService)가 중지되어 있어 해당 없음입니다.'
} elseif ($rdpState -ne 'Running') {
    $rdpEvidence += "`n- 설정 점검 결과(참고): $status"
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '원격 데스크톱 서비스(TermService)의 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요.'
}
$commandOutput = "$commandOutput`n$rdpEvidence"
} finally { Stop-CiipWorkspace }

# 2. lib를 통한 결과 저장
$purpose = "비인가자의 원격 터미널 접속을 제한하기 위함"
$threat = "원격 터미널의 그룹이나 계정을 제한하지 않으면 임의의 사용자가 원격으로 접속하여 해당 서버에 정보를 변경하거나 정보가 유출될 위험이 존재함"
$criteria_good = "(관리자 계정을 제외한)원격 접속이 가능한 계정을 생성하여 타 사용자의 원격 접속을 제한하고, 원격 접속 사용자 그룹에 불필요한 계정이 등록되어 있지 않은 경우"
$criteria_bad = "(관리자 계정을 제외한)원격 접속이 가능한 별도의 계정이 존재하지 않는 경우"
$remediation = "관리자 계정과 이외의 계정을 생성, 권한을 제한 사용 설정"

if ($null -eq $members) {
    try {
        . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
        $commandOutput += Get-CiipGroupNote 'S-1-5-32-555' $groupName
    } catch { $commandOutput += "`n- 참고 원격 그룹 대체 조회: 확인 불가" }
}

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
