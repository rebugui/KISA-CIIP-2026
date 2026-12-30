

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-17
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 하드 디스크 기본 공유 제거
# @Description : 하드디스크 기본 공유(C$, D$, ADMIN$) 제거 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-17"
$ITEM_NAME = "하드 디스크 기본 공유 제거"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check default administrative shares (C$, D$, ADMIN$)
try {
    $path = "HKLM:\SYSTEM\CurrentControlSet\Services\lanmanserver\parameters"
    $commandExecuted = '실행 없음: 기본 공유 조회 전 중단'
    $registryFailed = $false
    $sharesFailed = $false
    $errors = @()
    $autoShare = $null
    try {
        $autoShare = (Invoke-CiipCommand { Get-ItemProperty -Path $path -ErrorAction Stop } `
            -Display "Get-ItemProperty -Path $(ConvertTo-CiipArgument $path) -ErrorAction Stop").AutoShareServer
    } catch {
        $registryFailed = $true
        $errors += "AutoShareServer 조회 실패: $_"
    }

    $defaultShares = @()
    try {
        $defaultShares = @(Invoke-CiipCommand { Get-WmiObject -Class Win32_Share -ErrorAction Stop } | Where-Object {
            $_.Name -match '^([A-Za-z]|ADMIN)\$$'
        })
    } catch {
        $sharesFailed = $true
        $errors += "Win32_Share 조회 실패: $_"
    }

    $shareNames = ($defaultShares | ForEach-Object { $_.Name }) -join ', '

    if (($autoShare -is [int] -and $autoShare -eq 1) -or ($defaultShares.Count -gt 0)) {
        $finalResult = "VULNERABLE"
        $summary = "레지스트리 AutoShareServer가 1이거나 기본 공유(C$, D$, ADMIN$ 등)가 존재함 (보안 위협)"
        $status = "취약"
    } elseif ($autoShare -is [int] -and $autoShare -eq 0 -and $errors.Count -eq 0) {
        $finalResult = "GOOD"
        $summary = "레지스트리 AutoShareServer가 0이며 기본 공유(C$, D$, ADMIN$ 등)가 존재하지 않음"
        $status = "양호"
    } else {
        $finalResult = "MANUAL"
        $summary = if (!$registryFailed -and !$sharesFailed -and $null -eq $autoShare -and !$defaultShares.Count) {
            '현재 기본 공유는 없지만 AutoShareServer 값이 없어 재부팅 후 다시 생성될 수 있습니다.'
        } else { 'AutoShareServer 값 또는 기본 공유 목록을 확인하지 못함: 수동 확인 필요' }
        $status = "수동진단"
    }
    $settingText = if ($registryFailed) { '확인 불가' } elseif ($null -eq $autoShare) { '값 없음' } elseif ($autoShare -isnot [int]) { "$autoShare (DWORD 형식 확인 불가)" } else { $autoShare }
    $shareText = if ($sharesFailed) { '확인 불가' } elseif ($shareNames) { $shareNames } else { '없음' }
    $commandOutput = "- 레지스트리 경로: $path`n- AutoShareServer: $settingText`n- 기본 공유: $shareText"
    if (!$sharesFailed) {
        foreach ($share in $defaultShares) {
            $commandOutput += "`n- $($share.Name) 경로: $(if ($share.Path) { $share.Path } else { '확인 불가' })"
        }
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 기본 공유 설정: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "하드 디스크 기본 공유를 제거하여 시스템 정보 노출을 차단하고자함"
$threat = "Windows는 프로그램 및 서비스를 네트워크나 컴퓨터 환경에서 관리하기 위해 시스템 기본 공유 항목을 자동으로 생성함. 이를 제거하지 않으면 비인가자가 모든 시스템 자원에 접근할 수 있는 위험한 상황이 발생할 수 있으며 이러한 공유 기능의 경로를 이용하여 바이러스가 침투 위험이 존재함"
$criteria_good = "레지스트리의 AutoShareServer (WinNT: AutoShareWks)가 0이며 기본 공유가 존재하지 않는 경우"
$criteria_bad = "레지스트리의 AutoShareServer (WinNT: AutoShareWks)가 1이거나 기본 공유가 존재하는 경우"
$remediation = "기본 공유 중지 후 레지스트리 값 설정(IPC $, 일반 공유 제외)"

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
