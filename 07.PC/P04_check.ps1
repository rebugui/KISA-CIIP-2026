

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-04
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : 공유 폴더 제거
# @Description : 시스템의 공유폴더를 제거하여 외부 접근 경로 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-04"
$ITEM_NAME = "공유 폴더 제거"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = 'Get-SmbShare -IncludeHidden'
$details = @()
$finalResult = "MANUAL"
$status = "수동진단"
$defaultShares = @()
$openShares = @()
$unclearShares = @()
$needsReview = $false
$listed = $false
# Everyone 그룹 이름은 Windows 언어에 따라 다르므로 SID로도 찾는다.
$everyone = @('Everyone')
try { $everyone += [Security.Principal.SecurityIdentifier]::new('S-1-1-0').Translate([Security.Principal.NTAccount]).Value } catch { }
try {
    $shares = @(Invoke-CiipCommand { Get-SmbShare -IncludeHidden -ErrorAction Stop } -Fields Name,ShareType,Path,ScopeName)
    foreach ($share in $shares) {
        $name = [string]$share.Name
        $kind = [string]$share.ShareType
        $details += "- SMB 공유: $name ($kind) $($share.Path)"
        if ($kind -in @('IPC', 'PrintQueue', 'CommunicationDevice')) { continue }
        if ($kind -eq 'FileSystemDirectory' -and $name -match '^([A-Za-z]|ADMIN)\$$') { $defaultShares += $name; continue }
        $needsReview = $true
        if ($kind -ne 'FileSystemDirectory' -or !$name) { $unclearShares += "$(if ($name) { $name } else { '이름 확인 불가' }) (공유 종류 확인 필요)"; continue }
        try {
            $params = @{ Name = $name; ErrorAction = 'Stop' }
            if ($share.ScopeName) { $params.ScopeName = $share.ScopeName }
            $query = "Get-SmbShareAccess -Name $(ConvertTo-CiipArgument $name) -ErrorAction Stop"
            if ($params.ScopeName) { $query += " -ScopeName $(ConvertTo-CiipArgument $params.ScopeName)" }
            $acl = @(Invoke-CiipCommand { Get-SmbShareAccess @params } -Display $query)
            if (!$acl.Count) {
                $details += "- $name 공유 권한: 확인 불가 (항목 없음)"
                $unclearShares += "$name (권한 항목 없음)"
            }
            foreach ($entry in $acl) {
                $details += "- $name 공유 권한: $($entry.AccountName) $($entry.AccessControlType) $($entry.AccessRight)"
            }
            # 허용과 거부가 함께 있으면 실제 권한을 확정할 수 없다.
            $types = @($acl | Where-Object { $_.AccountName -in $everyone } | ForEach-Object { [string]$_.AccessControlType })
            if ($types.Count -and !@($types | Where-Object { $_ -ne 'Allow' }).Count) { $openShares += $name }
            elseif ($types -contains 'Allow') { $unclearShares += "$name (허용과 거부가 함께 있음)" }
        } catch {
            $details += "- $name 공유 권한: 확인 불가 (조회 실패)"
            $unclearShares += "$name (권한 조회 실패)"
        }
    }
    $listed = $true
    $details += "- 조회된 SMB 공유 수: $($shares.Count)"
    $details += "- 기본 공유: $(if ($defaultShares.Count) { $defaultShares -join ', ' } else { '없음' })"
    $details += "- Everyone 허용 공유: $(if ($openShares.Count) { $openShares -join ', ' } elseif ($unclearShares.Count) { '확인된 공유 없음' } else { '없음' })"
    if ($unclearShares.Count) { $details += "- Everyone 허용 여부 확인 필요 공유: $($unclearShares -join ', ')" }
} catch {
    $details += '- SMB 공유 목록: 확인 불가 (조회 실패)'
}
$autoShare = $null
try {
    $autoShare = (Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop }).AutoShareWks
    $autoText = if ($null -eq $autoShare) { '값 없음' } elseif ($autoShare -isnot [int]) { "$autoShare (DWORD 형식 확인 불가)" } else { $autoShare }
} catch {
    $autoText = '확인 불가'
}
$details += "- AutoShareWks: $autoText"

$reasons = @()
if ($defaultShares.Count) { $reasons += "기본 공유가 있습니다: $($defaultShares -join ', ')." }
if ($openShares.Count) { $reasons += "공유 권한에 Everyone 허용이 있습니다: $($openShares -join ', ')." }
if ($autoShare -is [int] -and $autoShare -eq 1) { $reasons += 'AutoShareWks가 1이라 기본 공유가 자동으로 만들어집니다.' }
if ($reasons.Count) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = $reasons -join ' '
} elseif (!$listed) {
    $summary = 'SMB 공유 목록을 조회할 수 없습니다. 관리자에게 공유 폴더 및 접근 권한 증적을 확인하세요.'
} elseif ($needsReview) {
    $summary = '공유 목록과 권한을 확인하고 담당자에게 업무 필요성, 실제 접근 권한 및 인증 설정 증적을 확인하세요.'
} elseif ($autoShare -is [int] -and $autoShare -eq 0) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '공유 폴더가 없고 AutoShareWks가 0입니다.'
} elseif ($autoText -eq '값 없음') {
    $summary = '현재 공유 폴더는 없지만 AutoShareWks 값이 없어 재부팅 후 기본 공유가 다시 생성될 수 있습니다.'
} elseif ($null -ne $autoShare) {
    $summary = "현재 공유 폴더는 없지만 AutoShareWks 값이 DWORD 0이나 1이 아닙니다: $autoText. 값을 0으로 설정했는지 확인하세요."
} else {
    $summary = '현재 공유 폴더는 없지만 AutoShareWks 값을 확인하지 못했습니다.'
}
$commandOutput = $details -join "`n"

# 2. 결과 저장
$purpose = '사용하지 않는 불필요한 공유 폴더를 해제하거나 불가피하게 사용하고 있는 공유 폴더의 경우 비밀번호를 설정하는 등의 조치를 통해 인가된 사용자만 접근할 수 있게 함으로써 무분별한 접근을 제한하기 위함'
$threat = '시스템 기본 공유 폴더의 경우 기본 드라이브를 개방해 놓고 사용하는 것과 같은 위험이 존재함(예시: 실행 창->\\192.168.16.xxx \C$로 C 드라이브 접근 가능) 접근 권한이 Everyone으로 설정된 공유 폴더는 정보 유출 및 악성 코드 유포의 접점이 될 수 있는 위험이 존재함'
$criteria_good = '불필요한 공유 폴더가 존재하지 않거나 공유 폴더에 접근 권한 및 비밀번호가 설정된 경우'
$criteria_bad = '불필요한 공유 폴더가 존재하거나 접근 권한 및 비밀번호 설정 없이 공유 폴더가 사용된 경우'
$remediation = '공유 폴더 불필요시 삭제 공유 폴더 필요하면 적절한 접근 권한 부여 및 비밀번호 설정 조치 후''AutoShareWks''값 변경으로 자동 공유 방지'

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    foreach ($ciipShare in $shares) {
        if ($ciipShare.ShareType -eq 'FileSystemDirectory' -and $ciipShare.Name -notin $defaultShares) {
            $commandOutput += Get-CiipFolderNote $ciipShare.Path
        }
    }
} catch { $commandOutput += "`n- 참고 공유 NTFS: 확인 불가" }

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipPcSupplement $ITEM_ID) -join "`n")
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
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
