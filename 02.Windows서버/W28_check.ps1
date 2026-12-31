# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-28
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 터미널 서비스 암호화 수준 설정
# @Description : 터미널 서비스 암호화 수준 설정 여부 점검으로 통신 데이터 보호
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-28"
$ITEM_NAME = "터미널 서비스 암호화 수준 설정"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Run diagnostic
$commandExecuted = '실행 없음: 레지스트리 조회 전 중단'
try {
    $sources = @()
    $connectionPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $policyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    # First check if RDP is actually in use
    $rdpEnabled = $false
    $tsEnabled = (Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop }).fDenyTSConnections
    # 그룹 정책 값이 있으면 로컬 값보다 우선한다. 읽기 거부는 수동진단
    $ciipPolicyRead = $false
    $policy = $null
    try {
        $policy = Invoke-CiipCommand { Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction Stop }
    } catch [System.Management.Automation.ItemNotFoundException] { }
    $ciipPolicyRead = $true
    if ($null -ne $policy.fDenyTSConnections) {
        $tsEnabled = $policy.fDenyTSConnections
        $connectionPath = $policyPath
    }
    $sources += "- fDenyTSConnections 출처: $connectionPath"
    if ($tsEnabled -isnot [int] -or $tsEnabled -notin @(0, 1)) {
        throw "fDenyTSConnections 값을 확인할 수 없음: '$tsEnabled' (자료형: $(if ($null -eq $tsEnabled) { 'null' } else { $tsEnabled.GetType().Name }))"
    }
    if ($tsEnabled -eq 0) {
        $rdpEnabled = $true
    }

    if (-not $rdpEnabled) {
        $finalResult = "GOOD"
        $summary = "원격 데스크톱 서비스를 사용하지 않아 양호"
        $status = "양호"
        $commandOutput = '- fDenyTSConnections: 1 (원격 데스크톱 미사용)'
    } else {
        $regPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        # 읽기 거부는 아래 catch에서 수동진단, 키 없음은 값 없음과 동일
        $encryptionLevel = $null
        try {
            $encryptionLevel = (Invoke-CiipCommand { Get-ItemProperty -Path $regPath -ErrorAction Stop } `
                -Display "Get-ItemProperty -Path $(ConvertTo-CiipArgument $regPath) -ErrorAction Stop").MinEncryptionLevel
        } catch [System.Management.Automation.ItemNotFoundException] { }
        if ($null -ne $policy.MinEncryptionLevel) {
            $encryptionLevel = $policy.MinEncryptionLevel
            $regPath = $policyPath
        }
        $sources += "- MinEncryptionLevel 출처: $regPath"

        if ($null -ne $encryptionLevel) {
            if ($encryptionLevel -isnot [int] -or $encryptionLevel -notin @(1, 2, 3, 4)) {
                throw "MinEncryptionLevel 값 미확정: '$encryptionLevel' (자료형: $($encryptionLevel.GetType().Name)); 문서화된 DWORD 1~4 필요"
            }
            $levelName = switch ($encryptionLevel) {
                1 { '낮음' }
                2 { '클라이언트와 호환 가능(중간)' }
                3 { '높음' }
                4 { 'FIPS 호환' }
            }
            $commandOutput = "- fDenyTSConnections: 0`n- MinEncryptionLevel: $encryptionLevel ($levelName)`n- 실제 세션 협상 결과: 미확인"
            if ($encryptionLevel -in @(2, 3, 4)) {
                $finalResult = "GOOD"
                $summary = "RDP 설정 수준이 $levelName 으로 가이드의 중간 이상 기준에 해당함"
                $status = "양호"
            } else {
                $finalResult = "VULNERABLE"
                $summary = "RDP 설정 수준이 낮음(Level 1)으로 설정됨"
                $status = "취약"
            }
        } else {
            $finalResult = "MANUAL"
            $summary = "RDP 사용 중이나 암호화 수준 설정값이 없어 적용 수준 확인 필요"
            $status = "수동진단"
            $commandOutput = "- fDenyTSConnections: 0`n- MinEncryptionLevel: 확인 불가 (값 없음)"
        }
    }
} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- RDP 암호화 설정: 확인 불가'
}


if ($sources) { $commandOutput += "`n" + ($sources -join "`n") }

# TermService 중지 확인 시 N/A, 상태를 확정할 수 없으면 수동진단, 실행 중이면 기존 판정을 유지한다.
$rdpState = $null
try {
    $rdp = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -Filter "Name='TermService'" -ErrorAction Stop } -Fields State,StartMode)
    if ($rdp.Count -eq 1) {
        $rdpState = [string]$rdp[0].State
        $rdpEvidence = "- TermService 상태: $rdpState`n- TermService 시작 방식: $($rdp[0].StartMode)"
    } else {
        $rdpEvidence = "- TermService 상태: 확인 불가 (조회 $($rdp.Count)건)"
    }
} catch { $rdpEvidence = '- TermService 상태: 확인 불가' }
if ($rdpState -eq 'Stopped') {
    $finalResult = 'N/A'
    $status = 'N/A'
    $summary = '원격 데스크톱 서비스(TermService)가 중지되어 있어 해당 없음입니다.'
} elseif ($rdpState -ne 'Running') {
    $rdpEvidence += "`n- 설정 점검 결과(참고): $status"
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '원격 데스크톱 서비스(TermService)의 상태를 확정할 수 없습니다. 서비스 상태와 설정 점검 결과를 확인하세요.'
}
$commandOutput = "$commandOutput`n$rdpEvidence"
# 2. lib를 통한 결과 저장
$purpose = "원격 데스크톱 서비스 암호화 설정으로 데이터를 암호화하여 클라이언트와 서버 간의 통신에서 전송되는 데이터를 보호하기 위함"
$threat = "서버 접속 시에 낮은 암호화 수준을 적용할 경우 악의적인 사용자에 의해 서버와 클라이언트 간 주고받는 정보가 노출될 위험이 존재함"
$criteria_good = "원격 데스크톱 서비스를 사용하지 않거나 사용 시 암호화 수준을'클라이언트와 호환 가능(중간)' 이상으로 설정한 경우"
$criteria_bad = "원격 데스크톱 서비스를 사용하고 암호화 수준이'낮음'으로 설정한 경우"
$remediation = "원격 데스크톱 서비스의 가동을 '중지' 및 '사용 안 함' 설정을 하거나, 부득이하게 사용할 경우 암호화 수준 설정 적용"

try {
    . (Join-Path $PSScriptRoot 'lib/report-notes.ps1')
    $commandOutput += "`n" + (@(Get-CiipServerSupplement $ITEM_ID) -join "`n")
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
    -GuidelineRemediation $remediation

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
