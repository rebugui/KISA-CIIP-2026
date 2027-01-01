

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-17
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 상
# @Title       : CD, DVD, USB 메모리 등과 같은 미디어의 자동실행 방지 등 이동식 미디어에 대한 보안대책 수립
# @Description : 이동식 미디어 자동 실행 기능을 비활성화하여 악성코드 실행 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-17"
$ITEM_NAME = "CD, DVD, USB 메모리 등과 같은 미디어의 자동실행 방지 등 이동식 미디어에 대한 보안대책 수립"
$SEVERITY = "상"
$CATEGORY = "4.보안관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check autorun settings for removable media
# 정책은 컴퓨터 설정이 사용자 설정보다 우선한다. 제어판 설정(DisableAutoplay)은 점검을 실행한 계정의 값이다.
$commandExecuted = '실행 없음: 자동 실행 정책 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$values = @{}
$facts = @()
$failed = $false
foreach ($entry in @(
    @{Label='컴퓨터 정책 NoDriveTypeAutoRun'; Name='NoDriveTypeAutoRun'; Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='사용자 정책 NoDriveTypeAutoRun'; Name='NoDriveTypeAutoRun'; Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='컴퓨터 정책 NoDriveAutoRun'; Name='NoDriveAutoRun'; Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='사용자 정책 NoDriveAutoRun'; Name='NoDriveAutoRun'; Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='컴퓨터 정책 NoAutorun'; Name='NoAutorun'; Path='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='사용자 정책 NoAutorun'; Name='NoAutorun'; Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'}
    @{Label='제어판 자동 실행 DisableAutoplay'; Name='DisableAutoplay'; Path='HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers'}
)) {
    $value = $null
    $text = '미설정'
    try {
        $key = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $entry.Path -ErrorAction Stop } `
            -Display "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $entry.Path) -ErrorAction Stop"
        if ($null -ne $key -and $key.PSObject.Properties[$entry.Name]) {
            $value = $key.($entry.Name)
            $text = "$value"
            if ($value -isnot [int] -and $value -isnot [uint32]) {
                $text = "$value (DWORD 형식 확인 불가)"
                $value = $null
                $failed = $true
            }
        }
    } catch [System.Management.Automation.ItemNotFoundException] {
    } catch {
        $text = '확인 불가 (조회 실패)'
        $failed = $true
    }
    $values[$entry.Label] = $value
    if ($entry.Path -like 'HKLM:*' -and $entry.Name -eq 'NoDriveTypeAutoRun') { $machineFailed = $failed }
    $facts += "- $($entry.Label): $text ($($entry.Path))"
}
$mask = $values['컴퓨터 정책 NoDriveTypeAutoRun']
# 우선하는 컴퓨터 정책을 읽지 못했으면 사용자 정책으로 대신하지 않는다.
if ($null -eq $mask -and !$machineFailed) { $mask = $values['사용자 정책 NoDriveTypeAutoRun'] }
$autoplay = $values['제어판 자동 실행 DisableAutoplay']
# 4(0x04)는 이동식 드라이브, 32(0x20)는 CD-ROM의 자동 실행을 끈다.
$mediaOff = if ($null -ne $mask) { $mask -band 0x24 } else { 0 }
# NoDriveAutoRun은 드라이브 문자별로 자동 실행을 끄고, NoAutorun이 1이면 autorun.inf 명령을 실행하지 않는다.
$driveLetters = $values['컴퓨터 정책 NoDriveAutoRun']
if ($null -eq $driveLetters) { $driveLetters = $values['사용자 정책 NoDriveAutoRun'] }
$noAutorun = $values['컴퓨터 정책 NoAutorun']
if ($null -eq $noAutorun) { $noAutorun = $values['사용자 정책 NoAutorun'] }
$commandOutput = $facts -join "`n"

if ($mask -eq 255) {
    $summary = '모든 드라이브의 자동 실행 금지 정책을 확인했습니다. 기관 관리 절차 문서와 이행 기록을 별도로 대조하세요.'
} elseif ($autoplay -eq 1) {
    $summary = '점검을 실행한 계정의 제어판에서 자동 실행이 꺼져 있습니다. PC를 사용하는 다른 계정의 설정과 기관 관리 절차 이행 여부를 확인하세요.'
} elseif ($failed) {
    $summary = '자동 실행 설정을 일부 확인하지 못했습니다. 이동식 미디어의 유효 자동 실행 설정과 기관 관리 절차 이행 여부를 확인하세요.'
} elseif ($mediaOff) {
    $summary = '일부 드라이브에만 자동 실행 금지 정책이 있습니다. 이동식 미디어의 유효 자동 실행 설정과 기관 관리 절차 이행 여부를 확인하세요.'
} elseif ($driveLetters -or $noAutorun -eq 1) {
    $summary = '드라이브 문자별 자동 실행 금지(NoDriveAutoRun) 또는 autorun 명령 실행 금지(NoAutorun) 정책이 있습니다. 이동식 미디어에 적용되는지와 기관 관리 절차 이행 여부를 확인하세요.'
} elseif ($null -eq $autoplay -or $autoplay -eq 0) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = 'CD와 이동식 미디어의 자동 실행을 끄는 정책과 제어판 설정이 없습니다. 제어판 설정은 점검을 실행한 계정에서만 확인했으므로, PC를 사용하는 계정이 다르면 그 계정에서도 확인하세요.'
} else {
    $summary = '제어판 자동 실행 설정값이 예상 범위를 벗어났습니다. 이동식 미디어의 유효 자동 실행 설정과 기관 관리 절차 이행 여부를 확인하세요.'
}
$review = $env:CIIP_PC_MEDIA_PROCEDURE_REVIEW
if ($review -in 'ABSENT','IMPLEMENTED') {
    $commandOutput += "`n- 이동식 미디어 관리 절차(담당자 진술): $(if ($review -eq 'IMPLEMENTED') { '이행' } else { '미수립' }) ($review)"
} elseif ($review) {
    $commandOutput += "`n- 이동식 미디어 관리 절차(담당자 진술): $review (형식 오류)"
}


# 2. Define guideline variables
$purpose = 'CD/DVD,USB 메모리 등과 같은 이동식 미디어를 USBport에 연결 시 자동 실행을 차단하기 위함'
$threat = 'CD/DVD, USB 메모리 등과 같은 이동식 미디어가 자동 실행되는 경우 미디어에 탑재된''Autorun.i nf''파일을 통해 다른 응용 프로그램이 자동 실행될 수 있는 위험이 존재함 이동식 미디어가 사용될 때 읽기 기능을 통해 바이러스 감염이 생길 수 있고, 쓰기 기능을 통하여 주요 정보 유출이 발생할 수 있음'
$criteria_good = '미디어 사용 시 자동 실행되지 않고 내부적으로 관리 절차를 수립하여 이행된 경우'
$criteria_bad = '미디어 사용 시 자동 실행되거나 내부적으로 관리 절차가 수립되지 않은 경우'
$remediation = '미디어 자동 실행 방지 설정'

# 3. Save results using Save-DualResult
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

Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
