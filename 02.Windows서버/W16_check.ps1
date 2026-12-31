

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-16
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 공유 권한 및 사용자 그룹 설정
# @Description : 공유 폴더 권한 설정 점검으로 Everyone 권한 부여 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-16"
$ITEM_NAME = "공유 권한 및 사용자 그룹 설정"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$commandExecuted = '실행 없음: 공유 조회 전 중단'
$shareFacts = @()
try {
    $shares = @(Invoke-CiipCommand { Get-WmiObject Win32_Share -ErrorAction Stop } | Where-Object {
        ($_.Type -band 0xff) -eq 0 -and
        -not ($_.Name -eq 'ADMIN$' -and $_.Path -eq $env:SystemRoot) -and
        -not ($_.Name -match '^[a-z]\$$' -and $_.Path.TrimEnd('\') -eq ($_.Name.Substring(0,1) + ':'))
    })
    $shareFacts = @($shares | ForEach-Object { "- 공유 $($_.Name): 권한 확인 불가" })
    $settings = @(Invoke-CiipCommand { Get-WmiObject Win32_LogicalShareSecuritySetting -ErrorAction Stop })
    $exposed = @()
    $unknown = @()
    foreach ($share in $shares) {
        try {
            $entry = @($settings | Where-Object { $_.Name -eq $share.Name })
            if ($entry.Count -ne 1) { throw '공유 보안 정보 확인 필요' }
            $result = Invoke-CiipCommand { $entry[0].GetSecurityDescriptor() } -Nested @{
                Descriptor = @{ DACL = @{ Trustee = 'SIDString'; AccessMask = $null; AceType = $null } }
            }
            if ($result.ReturnValue -ne 0 -or $null -eq $result.Descriptor.DACL) { throw 'DACL 확인 필요' }
            $allow = $false
            $deny = $false
            foreach ($ace in $result.Descriptor.DACL) {
                if (!$ace.Trustee.SIDString) { throw 'SID 확인 필요' }
                if ($ace.Trustee.SIDString -ne 'S-1-1-0' -or !$ace.AccessMask) { continue }
                if ($ace.AceType -eq 0) { $allow = $true }
                elseif ($ace.AceType -eq 1) { $deny = $true }
                else { throw 'ACE 형식 확인 필요' }
            }
            if ($allow -and $deny) { $unknown += $share.Name }
            elseif ($allow) { $exposed += $share.Name }
        } catch { $unknown += $share.Name }
    }
    $shareFacts = foreach ($share in $shares) {
        $access = if ($share.Name -in $unknown) { '권한 확인 불가' } elseif ($share.Name -in $exposed) { 'Everyone 허용' } else { 'Everyone 허용 없음' }
        "- 공유 $($share.Name): $access"
    }
    $allowedShares = if ($exposed.Count) { $exposed -join ', ' } else { '없음' }
    $unknownShares = if ($unknown.Count) { $unknown -join ', ' } else { '없음' }
    $commandOutput = "- 일반 디스크 공유: $($shares.Count)개`n- Everyone 허용 확인: $allowedShares`n- 권한 확인 불가: $unknownShares"
    if ($exposed.Count) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '일반 공유에 Everyone 허용 권한이 있습니다.'
    } elseif ($unknown.Count) {
        $finalResult = 'MANUAL'
        $status = '수동진단'
        $summary = '미확인 공유의 유효 접근 권한을 검토하십시오.'
    } else {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '확인한 일반 공유에 Everyone 허용 권한이 없습니다.'
    }
} catch {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '공유 또는 보안 정보 조회에 실패했습니다.'
    $commandOutput = '- 일반 디스크 공유 권한: 확인 불가'
}

if ($shareFacts) { $commandOutput += "`n" + ($shareFacts -join "`n") }

# 2. lib를 통한 결과 저장
$purpose = "기본 공유인 C$, D$, Admin$, IPC$ 등을 제외한 공유 폴더에 Everyone 그룹으로 공유되는 것을 금지하여 익명 사용자의 접근을 차단하기 위함"
$threat = "Everyone이 공유 계정에 포함되어 있으면 익명 사용자의 접근이 가능하여 내부 정보 유출 및 악성 코드 감염 위험이 존재함"
$criteria_good = "일반 공유 디렉터리가 없거나 공유 디렉터리 접근 권한에 Everyone 권한이 없는 경우"
$criteria_bad = "일반 공유 디렉터리의 접근 권한에 Everyone 권한이 있는 경우"
$remediation = "공유 디렉터리 접근 권한에서 Everyone 권한 제거 후 필요한 계정 추가"

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    foreach ($ciipShare in $shares) { $commandOutput += Get-CiipFolderNote $ciipShare.Path }
} catch { $commandOutput += "`n- 참고 공유 NTFS: 확인 불가" }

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
