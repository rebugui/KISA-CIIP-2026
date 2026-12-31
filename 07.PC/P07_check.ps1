

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-07
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 중
# @Title       : 파일 시스템이 NTFS 포맷으로 설정
# @Description : 파일 시스템이 NTFS 포맷으로 설정되어 있는지 확인하여 암호화 및 접근 제어 기능 보장
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-07"
$ITEM_NAME = "파일 시스템이 NTFS 포맷으로 설정"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = "Get-Volume"
$commandOutput = ""
$finalResult = "MANUAL"
$status = "수동진단"
try {
    $volumes = @(Invoke-CiipCommand { Get-Volume -ErrorAction Stop } -Fields DriveLetter,Path,DriveType,FileSystem)
    $weakFormats = @('FAT', 'FAT12', 'FAT16', 'FAT32', 'exFAT')
    # EFI 시스템 파티션은 UEFI 부팅에 FAT32가 필요하므로 파티션 형식으로 확인해 제외한다.
    $efiPaths = @()
    $dataPaths = @()
    $efiUnknown = $false
    if (@($volumes | Where-Object { [string]$_.DriveType -eq 'Fixed' -and [string]$_.FileSystem -in $weakFormats }).Count) {
        try {
            $partitions = @(Invoke-CiipCommand { Get-Partition -ErrorAction Stop } -Fields DiskNumber,PartitionNumber,GptType,MbrType,AccessPaths)
            foreach ($partition in $partitions) {
                $gpt = ([string]$partition.GptType).Trim('{', '}')
                $paths = @($partition.AccessPaths | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('\') })
                # 239(0xEF)는 MBR 디스크의 EFI 시스템 파티션이다.
                if ($gpt -eq 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b' -or $partition.MbrType -eq 239) {
                    $efiPaths += $paths
                    if (!$paths.Count) { $efiUnknown = $true }
                }
                elseif ($gpt -or $partition.MbrType) { $dataPaths += $paths }
            }
        } catch { $dataPaths = @() }
    }
    $checked = 0
    $weak = @()
    $unknown = @()
    $volumeDetails = @()
    foreach ($vol in $volumes) {
        $kind = [string]$vol.DriveType
        if ($kind -in @('CD-ROM', 'RAM Disk')) { continue }
        $format = [string]$vol.FileSystem
        $label = "볼륨 $($volumeDetails.Count + 1)"
        $place = if ($vol.DriveLetter) { "$($vol.DriveLetter):" } else { $label }
        $note = ''
        $keys = @(([string]$vol.Path).TrimEnd('\'); if ($vol.DriveLetter) { "$($vol.DriveLetter):" }) | Where-Object { $_ }
        if ($kind -eq 'Removable') { $note = ', 판정 제외: 이동식 디스크' }
        # 가이드의 점검 대상은 하드 디스크이므로 네트워크 볼륨은 판정하지 않는다. Get-Volume은 Remote로 표시한다.
        elseif ($kind -in @('Network', 'Remote')) { $note = ', 판정 제외: 네트워크 볼륨' }
        elseif (@($keys | Where-Object { $_ -in $efiPaths }).Count) { $note = ', 판정 제외: EFI 시스템 파티션' }
        else {
            $checked++
            if ($kind -ne 'Fixed') { $unknown += $place }
            elseif ($format -in $weakFormats) {
                # 드라이브 문자가 없거나 경로를 읽지 못한 EFI 파티션이 있으면 EFI가 아닌 파티션으로 확인될 때만 취약으로 본다.
                if ((!$vol.DriveLetter -or $efiUnknown) -and !@($keys | Where-Object { $_ -in $dataPaths }).Count) {
                    $unknown += $place
                    $note = ', EFI 시스템 파티션 여부 확인 불가'
                } else { $weak += "$place $format" }
            } elseif ($format -ne 'NTFS') { $unknown += $place }
        }
        $volumeDetails += "- $label 파일 시스템: $(if ($format) { $format } else { '확인 불가' }) ($kind $($vol.DriveLetter) $($vol.Path)$note)"
    }
    $commandOutput = (@("- 대상 볼륨 수: $checked") + $volumeDetails) -join "`n"
    if ($weak.Count) {
        $finalResult = "VULNERABLE"
        $summary = "NTFS가 아닌 디스크 볼륨이 있습니다: $($weak -join ', ')"
        $status = "취약"
    } elseif ($unknown.Count) {
        $summary = "디스크 관리에서 다음 볼륨의 종류와 파일 시스템을 확인하세요: $($unknown -join ', ')"
    } elseif ($checked) {
        $finalResult = "GOOD"
        $summary = "대상 디스크 볼륨 ${checked}개 모두 NTFS"
        $status = "양호"
    } else {
        $summary = "점검할 하드디스크 볼륨을 찾지 못했습니다. 디스크 관리에서 확인하세요."
    }
} catch {
    $summary = "진단 실패: 수동 확인 필요"
    $commandOutput = '- 디스크 볼륨: 확인 불가 (조회 실패)'
}

# 2. 결과 저장
$purpose = '보안성 기능이 없는 FAT32를 지양하고 사용 권한 및 암호화를 통해 특정 파일에 대한 특정 사용자의 액세스를 제한할 수 있는 NTFS를 사용하여 보안성을 강화하기 위함'
$threat = 'FAT32 파일 시스템을 사용하는 경우, 사용자의 컴퓨터에 액세스하는 사람은 누구나 컴퓨터 안에 있는 파일을 읽을 수 있으므로, 중요 파일에 접근할 수 없는 비인가자가 주요 정보를 유출할 수 있는 위험이 존재함'
$criteria_good = '모든 디스크 볼륨의 파일 시스템이 NTFS인 경우'
$criteria_bad = '모든 디스크 볼륨의 파일 시스템이 FAT32인 경우'
$remediation = '모든 디스크 볼륨에 대해 파일 시스템 NTFS로 변경'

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
