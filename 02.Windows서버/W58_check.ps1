# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-58
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 사용자별 홈 디렉터리 권한 설정
# @Description : 홈 디렉터리 권한 설정으로 비인가 사용자 정보 노출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-58"
$ITEM_NAME = "사용자별 홈 디렉터리 권한 설정"
$SEVERITY = "중"
$CATEGORY = "5.보안관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$commandExecuted = 'Get-CimInstance Win32_UserProfile'
$paths = @()
$unknown = @()
$exposed = @()
try {
    $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { !$_.Special })
    foreach ($profile in $profiles) {
        if ($profile.LocalPath) { $paths += $profile.LocalPath }
        else { $unknown += '사용자 프로필 경로 미확인' }
    }
} catch { $unknown += '프로필 목록 조회 실패' }

try {
    $commandExecuted += '; Get-CimInstance Win32_UserAccount -Filter ''LocalAccount=True'''
    $accounts = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop)
    foreach ($account in $accounts) {
        try {
            $commandExecuted += "; [ADSI]'WinNT://$env:COMPUTERNAME/$($account.Name),user' (HomeDirectory)"
            $user = [ADSI]("WinNT://$env:COMPUTERNAME/$($account.Name),user")
            $user.RefreshCache(@('HomeDirectory'))
            $directory = $user.HomeDirectory.Value
            if ($directory) { $paths += $directory }
        } catch { $unknown += "$($account.Name) 홈 경로 조회 실패" }
    }
} catch { $unknown += '로컬 계정 목록 조회 실패' }

foreach ($path in @($paths | Sort-Object -Unique)) {
    if ($path -notmatch '^[A-Za-z]:\\') { $unknown += $path; continue }
    try {
        $commandExecuted += "; Get-Acl -LiteralPath '$path'"
        $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
        $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
        $everyone = @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
        $allowed = @($everyone | Where-Object { $_.AccessControlType -eq 'Allow' })
        $denied = @($everyone | Where-Object { $_.AccessControlType -eq 'Deny' })
        if ($allowed.Count -and $denied.Count) { $unknown += $path }
        elseif ($allowed.Count) { $exposed += $path }
        elseif (!$rules.Count) { $unknown += $path }
    } catch { $unknown += $path }
}
# AD 조회 없이 로컬에서 도메인 가입 여부만 확인한다.
$domainState = '확인 실패'
try {
    $commandExecuted += '; Get-CimInstance Win32_ComputerSystem'
    $partOfDomain = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).PartOfDomain
    if ($partOfDomain -is [bool]) {
        if ($partOfDomain) { $domainState = '가입' } else { $domainState = '미가입' }
    }
} catch { }
$commandOutput = "검사 대상: $($paths -join ', ') / Everyone 허용: $($exposed -join ', ') / 확인 필요: $($unknown -join ', ') / 도메인 가입: $domainState"
if ($exposed.Count) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '사용자 홈 디렉터리에 Everyone 허용 권한이 있습니다.'
} elseif ($unknown.Count -or !$paths.Count) {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '계정 홈 경로와 접근 권한을 추가 확인하십시오.'
} elseif ($domainState -eq '가입') {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '확인한 경로에는 Everyone 허용 권한이 없으나 도메인 가입 서버입니다. 이 서버에 있는 AD 사용자 홈 폴더(homeDirectory)의 권한을 확인하십시오.'
} elseif ($domainState -ne '미가입') {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '도메인 가입 여부를 확인하지 못했습니다. 도메인 가입 서버라면 이 서버에 있는 AD 사용자 홈 폴더(homeDirectory)의 권한을 확인하십시오.'
} else {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '확인한 사용자 홈 디렉터리에 Everyone 허용 권한이 없습니다.'
}

# 2. lib를 통한 결과 저장
$purpose = "사용자 홈 디렉터리에 적절한 권한을 부여하여 비인가 사용자에 의한 불필요한 정보 노출을 방지하기 위함"
$threat = "사용자 계정별 홈 디렉터리의 권한이 제한되어 있지 않으면 임의의 사용자나 다른 사용자의 홈 디렉터리에 악의적인 목적으로 접근할 수 있으며, 접근 후 의도 또는, 의도하지 않은 행위로 시스템에 악영향을 미칠 위험이 존재함"
$criteria_good = "홈 디렉터리에 Everyone 권한이 없는 경우(All Users, Default User 디렉터리 제외)"
$criteria_bad = "홈 디렉터리에 Everyone 권한이 있는 경우"
$remediation = "Everyone 권한 제거"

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
