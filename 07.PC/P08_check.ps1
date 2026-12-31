

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-08
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 중
# @Title       : 대상 시스템이 Windows 서버를 제외한 다른 OS로 멀티 부팅이 가능하지 않도록 설정
# @Description : 대상 시스템이 Windows 서버를 제외한 다른 OS로 멀티 부팅이 가능하지 않도록 설정
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-08"
$ITEM_NAME = "대상 시스템이 Windows 서버를 제외한 다른 OS로 멀티 부팅이 가능하지 않도록 설정"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic using bcdedit
# BCD의 OS 파티션과 시스템 경로를 대조하고 연결된 Windows 복구 환경을 구분
# 조회 권한 부족/실패 시 부트 항목 0개로 간주하지 않고 수동진단 처리
$commandExecuted = 'bcdedit /enum osloader'
$commandOutput = ""
try {
    $bcdOutput = Invoke-CiipCommand { bcdedit /enum osloader 2>&1 } -Native | Out-String
    $bcdExitCode = $LASTEXITCODE
    $commandOutput = '- BCD 부팅 항목: 확인 불가 (조회 실패 또는 권한 부족)'

    if ($bcdExitCode -ne 0 -or
        $bcdOutput -match 'Access is denied' -or
        $bcdOutput -match 'could not be opened' -or
        $bcdOutput -match '액세스가 거부') {
        $finalResult = "MANUAL"
        $summary = "bcdedit 조회 실패 또는 권한 부족: 관리자 권한으로 멀티부팅 여부 수동 확인 필요"
        $status = "수동진단"
    } else {
        $targets = @{}
        $identifiers = @{}
        $linkedRecovery = @{}
        $recoveryCandidates = @()
        $ambiguous = $false
        $blocks = $bcdOutput.Trim() -split '\r?\n[ \t]*\r?\n'
        foreach ($block in $blocks) {
            $fields = @{}
            $lines = @($block -split '\r?\n')
            if ($lines.Count -lt 3 -or $lines[1].Trim() -notmatch '^-+$') { $ambiguous = $true; continue }
            foreach ($line in $lines[2..($lines.Count - 1)]) {
                if ($line -notmatch '^\s*(\S+)\s+(.+?)\s*$') { continue }
                $key = $matches[1]
                $value = $matches[2]
                if ($key -eq '식별자') { $key = 'identifier' }
                if ($fields.ContainsKey($key)) { $ambiguous = $true }
                $fields[$key] = $value
            }
            $id = [string]$fields.identifier
            if ($id -notmatch '^\{(?:current|default|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\}$' -or $identifiers.ContainsKey($id)) {
                $ambiguous = $true
                continue
            }
            $identifiers[$id] = $true
            if ($fields.osdevice -match '^partition=[a-z]:$' -and $fields.device -eq $fields.osdevice -and
                $fields.systemroot -match '^\\[^\\:]+$' -and
                $fields.path -in @(("$($fields.systemroot)\system32\winload.exe"), ("$($fields.systemroot)\system32\winload.efi")) -and !$fields.winpe) {
                $targets["$($fields.osdevice)$($fields.systemroot)"] = $true
                if ($fields.recoverysequence) { $linkedRecovery[$fields.recoverysequence] = $true }
            } elseif ($fields.winpe -in @('Yes', '예') -and $fields.device -eq $fields.osdevice -and
                $fields.osdevice -match '^ramdisk=\[[^\]]+\]\\Recovery\\WindowsRE\\Winre\.wim,\{[^}]+\}$') {
                $recoveryCandidates += $id
            } else {
                $ambiguous = $true
            }
        }
        foreach ($id in $recoveryCandidates) {
            if (!$linkedRecovery.ContainsKey($id)) { $ambiguous = $true }
        }
        $finalResult = "MANUAL"
        $status = "수동진단"
        if ($ambiguous -or !$targets.Count) {
            $commandOutput = "- BCD 부팅 항목: 확인 불가 (식별 불완전)`n- 식별한 Windows 부팅 대상: $($targets.Count)개"
            $summary = "BCD 항목에서 Windows 부팅 대상과 복구 환경을 모두 식별할 수 없습니다. 디스크 구성과 설치 OS 목록을 확인하세요."
        } else {
            $commandOutput = "- Windows 부팅 대상: $($targets.Count)개`n- 연결된 복구 항목: $($recoveryCandidates.Count)개"
            $summary = "BCD에서 Windows 부팅 대상 $($targets.Count)개와 연결된 복구 항목 $($recoveryCandidates.Count)개를 확인했습니다. 다른 부트 관리자 및 오래된 항목이 있는지 디스크 구성과 운영체제 설치 목록을 대조하세요."
        }
        foreach ($target in ($targets.Keys | Sort-Object)) {
            $commandOutput += "`n- Windows 부팅 대상: $(Format-CiipValue $target)"
        }
        foreach ($recovery in $recoveryCandidates) {
            $commandOutput += "`n- 복구 항목: $(Format-CiipValue $recovery)"
        }
    }
} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: msconfig 또는 레지스트리 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- BCD 부팅 항목: 확인 불가 (조회 실패)'
}

# 2. 결과 저장
$purpose = '사용자 PC에서 멀티 부팅을 사용하는지를 점검하여 다른 OS를 이용한 주요 파일 시스템 접근을 차단하기 위함'
$threat = '멀티 부팅이 가능한 경우, 공격자는 해당 PC의 주요 OS 이외에 다른 OS로 부트하여 중요한 정보가 들어 있는 파일 시스템에 접근하여 주요 정보를 획득할 수 있는 위험이 존재함'
$criteria_good = 'PC 내에 하나의 OS만 설치된 경우'
$criteria_bad = 'PC 내에 2개 이상의 OS가 설치된 경우'
$remediation = '하나의 OS만 설치하여 운영함'

try {
    $ciipMenu = @(Invoke-CiipCommand {
        $listing = @(bcdedit 2>&1)
        if ($LASTEXITCODE -ne 0) { throw 'BCD 메뉴 조회 실패' }
        foreach ($part in (($listing -join "`n") -split '\r?\n\s*\r?\n')) {
            $heading = ($part.Trim() -split '\r?\n')[0]
            $kind = switch -Regex ($heading) {
                '^Windows (Boot Manager|부팅 관리자)$' { 'Boot Manager' }
                '^(Earlier Version of Windows|Windows Legacy OS Loader|이전 Windows OS 로더|Windows 레거시 OS 로더|이전 버전의 Windows)$' { 'Legacy OS Loader' }
                '^(Real.mode Boot Sector|실제 모드 부팅 섹터|실모드 부팅 섹터)$' { 'Real-mode Boot Sector' }
            }
            if (!$kind) { continue }
            $order = $false
            foreach ($row in ($part -split '\r?\n')) {
                if ($row -match '^\s*(identifier|식별자|default|displayorder|timeout)\s+(\{[a-z0-9-]+\}|\d+)\s*$') {
                    $order = $Matches[1] -eq 'displayorder'
                    "$kind $($Matches[1]) $($Matches[2])"
                } elseif ($order -and $row -match '^\s+(\{[a-z0-9-]+\})\s*$') {
                    "$kind displayorder $($Matches[1])"
                } else { $order = $false }
            }
        }
    } -Display 'bcdedit (부팅 관리자 및 구형·실제 모드 항목의 식별자와 메뉴 설정만)')
    if (!$ciipMenu.Count) { throw '메뉴 구역 미확인' }
    foreach ($ciipLine in $ciipMenu) { $commandOutput += "`n- 참고 BCD: $ciipLine" }
    if (!($ciipMenu -match '^(Legacy|Real-mode)')) { $commandOutput += "`n- 참고 구형·실제 모드 부팅 항목: 인식된 항목 없음" }
} catch { $commandOutput += "`n- 참고 BCD 메뉴: 확인 불가" }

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
