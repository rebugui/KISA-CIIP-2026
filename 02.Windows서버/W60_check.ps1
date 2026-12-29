# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-60
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 보안 채널 데이터 디지털 암호화 또는 서명
# @Description : 보안 채널 데이터 암호화 및 서명으로 인증 트래픽 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-60"
$ITEM_NAME = "보안 채널 데이터 디지털 암호화 또는 서명"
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

# 1. Check secure channel data encryption or signing
$policyPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
$policyNames = @('RequireSignOrSeal', 'SealSecureChannel', 'SignSecureChannel')
$commandExecuted = "Get-ItemProperty -Path $(ConvertTo-CiipArgument $policyPath) -ErrorAction Stop"
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "세 보안 채널 정책의 적용 상태를 확인할 수 없습니다."
$commandOutput = ""
try {
    $netlogon = Invoke-CiipCommand { Get-ItemProperty -Path $policyPath -ErrorAction Stop } -Display $commandExecuted -Fields $policyNames
    $disabled = @()
    $verified = @()
    $evidence = foreach ($name in $policyNames) {
        $property = $netlogon.PSObject.Properties[$name]
        $known = $property -and $property.Value -is [int] -and $property.Value -in @(0, 1)
        $value = if ($known) { $property.Value } else { '확인 불가' }
        if ($known -and $value -eq 0) { $disabled += $name }
        if ($known -and $value -eq 1) { $verified += $name }
        if ($known) {
            "- ${name}: $value"
        } elseif ($property) {
            $raw = $property.Value
            $type = if ($null -eq $raw) { 'null' } else { $raw.GetType().Name }
            "- ${name}: 확인 불가 (원값: $raw, 자료형: $type)"
        } else {
            "- ${name}: 확인 불가 (값 없음)"
        }
    }
    $commandOutput = $evidence -join "`n"
    if ($disabled.Count -gt 0) {
        $finalResult = "VULNERABLE"
        $status = "취약"
        $summary = "비활성 보안 채널 정책: $($disabled -join ', ')"
    } elseif ($verified.Count -eq $policyNames.Count) {
        $finalResult = "GOOD"
        $status = "양호"
        $summary = "세 보안 채널 정책이 모두 활성화되어 있습니다."
    }
} catch {
    $commandOutput = '- Netlogon 정책: 확인 불가 (레지스트리를 조회할 수 없습니다)'
}

# 독립 서버로 일치할 때만 도메인 구성원 정책의 적용 범위에서 제외한다.
$membership = '- 도메인 가입 여부: 확인 불가 (응답 누락 또는 역할 불일치)'
try {
    $systems = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain,DomainRole)
    if ($systems.Count -eq 1) {
        $joined = $systems[0].PartOfDomain
        $role = $systems[0].DomainRole
        if ($joined -is [bool] -and ($role -is [uint16] -or $role -is [int])) {
            if (!$joined -and $role -eq 2) {
                $membership = '- 도메인 가입 여부: 미가입 (독립 서버, DomainRole=2)'
                $finalResult = 'N/A'
                $status = 'N/A'
                $summary = '독립 서버에는 도메인 구성원 보안 채널 정책이 적용되지 않습니다.'
            } elseif ($joined -and $role -in 3,4,5) {
                $membership = "- 도메인 가입 여부: 가입 (DomainRole=$role)"
            }
        }
    }
} catch {
    $membership = '- 도메인 가입 여부: 확인 불가 (조회 실패)'
}
$commandOutput = "$membership`n$commandOutput"

# 2. lib를 통한 결과 저장
$purpose = "해당 정책을 활성화하여 보안 채널의 서명 또는 암호화를 협상하지 않는 한 보안 채널을 확립하지 않기 위함"
$threat = "보안 채널이 암호화되지 않으면 인증 트래픽 끼어들기 공격, 반복 공격 및 기타 유형의 네트워크 공격 등의 위험이 존재함"
$criteria_good = "아래 3가지 정책 모두 '사용'으로 되어있는 경우 도메인 구성원: 보안 채널 데이터를 디지털 암호화 또는 서명(항상) 도메인 구성원: 보안 채널 데이터를 디지털 암호화(가능한 경우) 도메인 구성원: 보안 채널 데이터 디지털 서명(가능한 경우)"
$criteria_bad = "아래 3가지 정책 중 일부가 '사용 안 함'으로 되어있는 경우 도메인 구성원: 보안 채널 데이터를 디지털 암호화 또는 서명(항상) 도메인 구성원: 보안 채널 데이터를 디지털 암호화(가능한 경우) 도메인 구성원: 보안 채널 데이터 디지털 서명(가능한 경우)"
$remediation = "보안 채널 데이터를 디지털 암호화· 서명 관련 3개 정책 →사용"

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
