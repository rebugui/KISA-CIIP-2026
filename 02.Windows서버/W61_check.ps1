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

# Inspect mounted fixed volumes, including volumes mounted in an NTFS directory.
$commandExecuted = '실행 없음: 고정 볼륨 조회 전 중단'
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "고정 볼륨의 파일 시스템을 확인하십시오."
try {
    $volumes = @(Invoke-CiipCommand { Get-CimInstance Win32_Volume -Filter 'DriveType=3' -ErrorAction Stop } -Fields DeviceID,DriveLetter,Name,FileSystem,SystemVolume)
    $mountedIds = @(Invoke-CiipCommand { Get-CimInstance Win32_MountPoint -ErrorAction Stop } -Fields Volume -Nested @{ Volume = 'DeviceID' } | ForEach-Object { $_.Volume.DeviceID })
    $checked = @($volumes | Where-Object { $_.DriveLetter -or $_.DeviceID -in $mountedIds })
    $commandOutput = "- 검사 대상 고정 볼륨: $($checked.Count)개"
    foreach ($volume in $checked) {
        $commandOutput += "`n- $($volume.Name) 파일 시스템: $(if ($volume.FileSystem) { $volume.FileSystem } else { '확인 불가' })"
    }
    $excluded = @($volumes | Where-Object { -not ($_.DriveLetter -or $_.DeviceID -in $mountedIds) })
    foreach ($volume in $excluded) {
        $commandOutput += "`n- 제외 볼륨 (드라이브 문자·연결 지점 없음): $($volume.Name) $(if ($volume.FileSystem) { $volume.FileSystem } else { '확인 불가' })"
    }
    $excludedFat = @($excluded | Where-Object { $_.FileSystem -in 'FAT','FAT16','FAT32' -and $_.SystemVolume -ne $true })
    if ($checked | Where-Object { $_.FileSystem -in 'FAT','FAT16','FAT32' }) {
        $finalResult = "VULNERABLE"
        $summary = "고정 볼륨에 FAT 파일 시스템이 있습니다."
        $status = "취약"
    } elseif ($checked.Count -gt 0 -and -not ($checked | Where-Object { $_.FileSystem -ne 'NTFS' }) -and -not $excludedFat.Count) {
        $finalResult = "GOOD"
        $summary = "확인한 고정 볼륨이 모두 NTFS를 사용합니다."
        $status = "양호"
    }
} catch {
    $commandOutput = '- 고정 볼륨: 확인 불가 (조회 실패)'
}

# 2. lib를 통한 결과 저장
$purpose = "FAT 파일 시스템에 비해 더 강화된 보안 기능을 제공하는 파일 시스템을 사용하기 위함 (파일과 디렉터리에 소유권과 사용 권한 설정이 가능하고 ACL(접근 통제 목록)을 제공)"
$threat = "FAT 파일 시스템 사용 시 사용자별 접근 통제를 적용할 수 없어 중요 정보에 대한 책임 추적성 확보가 어려운 위험이 존재함"
$criteria_good = "NTFS 파일 시스템을 사용하는 경우"
$criteria_bad = "FAT 파일 시스템을 사용하는 경우"
$remediation = "FAT 파일 시스템을 사용 시 가능한 NTFS 파일 시스템 변환 설정"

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
