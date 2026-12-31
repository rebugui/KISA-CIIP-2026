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
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$commandExecuted = '실행 없음: 사용자 프로필 조회 전 중단'
$paths = @()
$unknown = @()
$exposed = @()
try {
    $profiles = @(Invoke-CiipCommand { Get-CimInstance Win32_UserProfile -ErrorAction Stop } -Fields Special,LocalPath | Where-Object { !$_.Special })
    foreach ($profile in $profiles) {
        if ($profile.LocalPath) { $paths += $profile.LocalPath }
        else { $unknown += '사용자 프로필 경로 미확인' }
    }
} catch { $unknown += '프로필 목록 조회 실패' }

try {
    $accounts = @(Invoke-CiipCommand { Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop } -Fields Name)
    foreach ($account in $accounts) {
        try {
            $address = "WinNT://$env:COMPUTERNAME/$($account.Name),user"
            $query = "[ADSI]($(ConvertTo-CiipArgument $address))"
            $user = [ADSI]("WinNT://$env:COMPUTERNAME/$($account.Name),user")
            Add-CiipCommandResult -Display $query -Value $user -Fields Path
            $query = '$user.RefreshCache(@(''HomeDirectory''))'
            $user.RefreshCache(@('HomeDirectory'))
            Add-CiipCommandResult -Display $query -Value $null
            $query = '$user.HomeDirectory.Value'
            $directory = $user.HomeDirectory.Value
            Add-CiipCommandResult -Display $query -Value $directory
            if ($directory) { $paths += $directory }
        } catch {
            Add-CiipCommandResult -Display $query -Errors $_
            $unknown += "$($account.Name) 홈 경로 조회 실패"
        }
    }
} catch { $unknown += '로컬 계정 목록 조회 실패' }

foreach ($path in @($paths | Sort-Object -Unique)) {
    if ($path -notmatch '^[A-Za-z]:\\') { $unknown += $path; continue }
    try {
        $query = "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
        $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $path -ErrorAction Stop } -Display $query
        $query = '$acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])'
        try {
            $rules = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
            Add-CiipCommandResult -Display $query -Value $rules -Fields IdentityReference,AccessControlType -Nested @{ IdentityReference = 'Value' }
        } catch {
            Add-CiipCommandResult -Display $query -Errors $_
            throw
        }
        $everyone = @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
        $allowed = @($everyone | Where-Object { $_.AccessControlType -eq 'Allow' })
        $denied = @($everyone | Where-Object { $_.AccessControlType -eq 'Deny' })
        if ($allowed.Count -and $denied.Count) { $unknown += $path }
        elseif ($allowed.Count) { $exposed += $path }
        elseif (!$rules.Count) { $unknown += $path }
    } catch { $unknown += $path }
}
# AD 조회 없이 로컬에서 도메인 가입 여부만 확인한다.
$domainState = '확인 불가'
try {
    $partOfDomain = (Invoke-CiipCommand { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain).PartOfDomain
    if ($partOfDomain -is [bool]) {
        if ($partOfDomain) { $domainState = '가입' } else { $domainState = '미가입' }
    }
} catch { }
$commandOutput = @(
    "- 검사 대상: $(if ($paths.Count) { $paths -join ', ' } else { '확인 불가' })"
    "- Everyone 허용 경로: $(if ($exposed.Count) { $exposed -join ', ' } elseif ($unknown.Count -or !$paths.Count) { '확인 불가' } else { '없음' })"
    "- 확인 불가 항목: $(if ($unknown.Count) { $unknown -join ', ' } else { '없음' })"
    "- 도메인 가입 상태: $domainState"
) -join "`n"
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

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $ciipFolders = @(Invoke-CiipCommand {
        $baseFolder = Get-Item -LiteralPath 'C:\Users' -Force -ErrorAction Stop
        if (!$baseFolder.PSIsContainer -or ($baseFolder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw '기본 경로 미확인' }
        Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction Stop |
            Where-Object { $_.FullName -notin $paths -and !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) }
    } -Fields FullName,Name)
    if (!$ciipFolders.Count) { $commandOutput += "`n- 참고 목록 외 사용자 폴더: 없음" }
    foreach ($ciipFolder in $ciipFolders) {
        $ciipKind = if ($ciipFolder.Name -in 'Public','Default','Default User','All Users') { '공용·기본' } else { '수집한 홈 목록 외' }
        $commandOutput += "`n- 참고 폴더 구분 [$($ciipFolder.FullName)]: $ciipKind"
        $commandOutput += Get-CiipFolderNote $ciipFolder.FullName -EveryoneOnly
    }
} catch { $commandOutput += "`n- 참고 목록 외 사용자 폴더: 확인 불가" }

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
