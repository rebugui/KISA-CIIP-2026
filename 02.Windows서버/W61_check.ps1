# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-61
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 파일 및 디렉토리 보호
# @Description : NTFS 파일 시스템 사용으로 강화된 보안 기능 및 접근 통제 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-61"
$ITEM_NAME = "파일 및 디렉토리 보호"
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

# Inspect mounted fixed and removable volumes, including volumes mounted in an NTFS directory.
$commandExecuted = '실행 없음: 볼륨 조회 전 중단'
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "고정 볼륨과 이동식 볼륨의 파일 시스템을 확인하십시오."
$fatNames = 'FAT','FAT16','FAT32','exFAT'
$checked = @()
try {
    $volumes = @(Invoke-CiipCommand { Get-CimInstance Win32_Volume -Filter 'DriveType=2 OR DriveType=3' -ErrorAction Stop } -Fields DeviceID,DriveLetter,Name,Label,DriveType,FileSystem,Capacity,SystemVolume,BootVolume)
    $mountsKnown = $true
    try { $mountedIds = @(Invoke-CiipCommand { Get-CimInstance Win32_MountPoint -ErrorAction Stop } -Fields Volume -Nested @{ Volume = 'DeviceID' } | ForEach-Object { $_.Volume.DeviceID }) }
    catch { $mountedIds = @(); $mountsKnown = $false }
    # 카드나 디스크가 들어 있지 않은 이동식 드라이브는 파일 시스템도 용량도 없다.
    $empty = @($volumes | Where-Object { $_.DriveType -eq 2 -and !$_.FileSystem -and !$_.Capacity })
    $present = @($volumes | Where-Object { $_ -notin $empty })
    # 현재 부팅에 쓰지 않는 디스크와 문자가 없는 볼륨도 GPT 종류와 볼륨 ID로 대조한다.
    $efiPaths = @()
    if ($present | Where-Object { $_.FileSystem -in $fatNames }) {
        try {
            $efiPaths = @(Invoke-CiipCommand { Get-CimInstance -Namespace 'root/Microsoft/Windows/Storage' -ClassName MSFT_Partition -ErrorAction Stop } -Fields GptType,AccessPaths |
                Where-Object { $_.GptType -eq '{c12a7328-f81f-11d2-ba4b-00a0c93ec93b}' } | ForEach-Object { $_.AccessPaths })
        } catch { }
    }
    $efi = @($present | Where-Object { $_.DeviceID -and $_.DeviceID -in $efiPaths })
    $targets = @($present | Where-Object { $_ -notin $efi })
    $checked = @($targets | Where-Object { $_.DriveLetter -or $_.DeviceID -in $mountedIds })
    function Get-VolumeKind($volume) { if ($volume.DriveType -eq 2) { '이동식' } else { '고정' } }
    $commandOutput = "- 검사 대상 볼륨: $($checked.Count)개"
    if (!$mountsKnown) { $commandOutput += "`n- 연결 지점 조회 실패" }
    foreach ($volume in $checked) {
        $commandOutput += "`n- $($volume.Name) 종류: $(Get-VolumeKind $volume), 파일 시스템: $(if ($volume.FileSystem) { $volume.FileSystem } else { '확인 불가' })"
    }
    foreach ($volume in $efi) { $commandOutput += "`n- 제외 볼륨 (EFI 시스템 파티션): $($volume.Name) $($volume.FileSystem)" }
    foreach ($volume in $empty) { $commandOutput += "`n- 제외 볼륨 (매체 없는 이동식 드라이브): $($volume.Name)" }
    $excluded = @($targets | Where-Object { $_ -notin $checked })
    foreach ($volume in $excluded) {
        $commandOutput += "`n- 미연결 또는 연결 미확인 볼륨: $($volume.Name) 종류: $(Get-VolumeKind $volume), $(if ($volume.FileSystem) { $volume.FileSystem } else { '확인 불가' })"
    }
    $excludedFat = @($excluded | Where-Object { $_.FileSystem -in $fatNames })
    $fat = @($checked | Where-Object { $_.FileSystem -in $fatNames })
    if ($fat.Count) {
        $finalResult = "VULNERABLE"
        $summary = "FAT 계열 파일 시스템을 사용하는 볼륨이 있습니다: $(($fat | ForEach-Object { "$($_.Name) ($(Get-VolumeKind $_), $($_.FileSystem))" }) -join ', ')"
        $status = "취약"
    } elseif ($excludedFat.Count) {
        $summary = "드라이브 문자나 연결 지점을 확인하지 못한 FAT 계열 볼륨이 있습니다. 제조사 복구 파티션인지 확인하십시오."
    } elseif ($mountsKnown -and $checked.Count -gt 0 -and -not ($checked | Where-Object { $_.FileSystem -ne 'NTFS' })) {
        $finalResult = "GOOD"
        $summary = "확인한 고정 볼륨과 이동식 볼륨이 모두 NTFS를 사용합니다."
        $status = "양호"
    }
    if (($fat + $excludedFat) | Where-Object { $_.DriveType -eq 2 }) {
        $summary += " 점검용으로 꽂은 USB라면 제거한 뒤 다시 점검하십시오."
    }
} catch {
    $commandOutput = '- 볼륨: 확인 불가 (조회 실패)'
}

# 2. lib를 통한 결과 저장
$purpose = "FAT 파일 시스템에 비해 더 강화된 보안 기능을 제공하는 파일 시스템을 사용하기 위함 (파일과 디렉터리에 소유권과 사용 권한 설정이 가능하고 ACL(접근 통제 목록)을 제공)"
$threat = "FAT 파일 시스템 사용 시 사용자별 접근 통제를 적용할 수 없어 중요 정보에 대한 책임 추적성 확보가 어려운 위험이 존재함"
$criteria_good = "NTFS 파일 시스템을 사용하는 경우"
$criteria_bad = "FAT 파일 시스템을 사용하는 경우"
$remediation = "FAT 파일 시스템을 사용 시 가능한 NTFS 파일 시스템 변환 설정"

try {
    $ciipDrives = @(Invoke-CiipCommand { Get-CimInstance Win32_LogicalDisk -ErrorAction Stop } -Fields DeviceID,DriveType,FileSystem,VolumeName,ProviderName)
    foreach ($ciipDrive in $ciipDrives) {
        $ciipType = switch ([int]$ciipDrive.DriveType) { 2 { '이동식' }; 3 { '고정' }; 4 { '네트워크' }; 5 { 'CD-ROM' }; 6 { 'RAM 디스크' }; default { '알 수 없음' } }
        $commandOutput += "`n- 참고 드라이브 $($ciipDrive.DeviceID): 종류 $ciipType, 파일 시스템 $(if ($ciipDrive.FileSystem) { $ciipDrive.FileSystem } else { '없음' }), 이름 $(if ($ciipDrive.VolumeName) { $ciipDrive.VolumeName } else { '없음' })$(if ($ciipDrive.ProviderName) { ", 연결 대상 $($ciipDrive.ProviderName)" })"
    }
    if (!$ciipDrives.Count) { $commandOutput += "`n- 참고 드라이브 목록: 없음" }
} catch { $commandOutput += "`n- 참고 드라이브 목록: 확인 불가" }
foreach ($ciipLetter in @($checked | Where-Object { $_.DriveLetter } | ForEach-Object { $_.DriveLetter })) {
    try {
        $ciipInfo = @(Invoke-CiipCommand { & fsutil.exe fsinfo volumeinfo "$ciipLetter\" 2>$null } -Native -Display "fsutil.exe fsinfo volumeinfo $ciipLetter\")
        if ($LASTEXITCODE -ne 0) { throw '볼륨 정보 조회 실패' }
        $commandOutput += "`n- 참고 볼륨 정보 ${ciipLetter} $(@($ciipInfo | ForEach-Object { "$_".Trim() } | Where-Object { $_ }) -join '; ')"
    } catch { $commandOutput += "`n- 참고 볼륨 정보 ${ciipLetter} 확인 불가" }
}
try {
    $ciipAccess = @(Invoke-CiipCommand { (Get-Acl -LiteralPath 'C:\' -ErrorAction Stop).Access } -Display "(Get-Acl -LiteralPath 'C:\' -ErrorAction Stop).Access" -Fields IdentityReference,AccessControlType,FileSystemRights)
    if (!$ciipAccess.Count) { $commandOutput += "`n- 참고 C:\ 권한: 표시된 항목 없음" }
    foreach ($ciipAce in $ciipAccess) { $commandOutput += "`n- 참고 C:\ 권한: $($ciipAce.IdentityReference) $($ciipAce.AccessControlType) $($ciipAce.FileSystemRights)" }
} catch { $commandOutput += "`n- 참고 C:\ 권한: 확인 불가" }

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
