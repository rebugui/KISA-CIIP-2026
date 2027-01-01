

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-01
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : Administrator 계정 이름 변경 등 보안성 강화
# @Description : 기본 Administrator 계정 이름을 변경하여 무단 접근 위험 방지 및 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-01"
$ITEM_NAME = "Administrator 계정 이름 변경 등 보안성 강화"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check if Administrator account name is changed
try {
    $admins = @(Invoke-CiipCommand { Get-LocalUser -ErrorAction Stop } | Where-Object { $_.SID.Value -like "*-500" })
    if ($admins.Count -ne 1 -or [string]::IsNullOrWhiteSpace($admins[0].Name)) {
        throw 'RID 500 관리자 계정을 식별할 수 없습니다.'
    }
    $admin = $admins[0]

    if ($admin.Name -eq "Administrator") {
        $finalResult = 'MANUAL'
        $summary = '기본 계정 이름을 사용합니다. RID 500 계정의 강화된 비밀번호 적용 여부를 확인하십시오. 담당자 진술만으로 비밀번호 강도를 확정하지 않습니다.'
        $status = '수동진단'
    } else {
        $finalResult = "GOOD"
        $summary = "Administrator 계정 이름이 변경됨"
        $status = "양호"
    }

    $commandExecuted = ''
    $commandOutput = "- RID 500 관리자 계정 이름: $($admin.Name)"
    if ($admin.Name -eq 'Administrator' -and $env:CIIP_WINDOWS_ADMIN_PASSWORD_REVIEW -in @('STRONG', 'WEAK')) {
        $commandOutput += "`n- 담당자 진술: $env:CIIP_WINDOWS_ADMIN_PASSWORD_REVIEW (별도 증적 대조 필요)"
    } elseif ($admin.Name -eq 'Administrator' -and $env:CIIP_WINDOWS_ADMIN_PASSWORD_REVIEW) {
        $commandOutput += "`n- 담당자 진술: $env:CIIP_WINDOWS_ADMIN_PASSWORD_REVIEW (형식 오류)"
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandExecuted = ''
    $commandOutput = "- RID 500 관리자 계정 이름: 확인 불가"
}

# 2. lib를 통한 결과 저장
$purpose = "윈도우 기본 관리자 계정인 Administrator의 이름을 변경 또는 보안을 고려한, 잘 알려진 계정을 통한 악의적인 패스워드 추측 공격을 차단하기 위함"
$threat = "일반적으로 관리자 계정으로 잘 알려진 Administrator를 변경하지 않는 경우 악의적인 사용자의 패스워드 추측 공격을 통해 사용 권한 상승의 위험이 있으며, 관리자를 유인하여 침입자의 액세스를 허용하는 악성 코드를 실행할 위험이 존재함 윈도우 최상위 관리자 계정인 Administrator는 기본적으로 삭제하거나 잠글 수 없어 악의적인 사용자의 목표가 될 위험이 존재함"
$criteria_good = "Administrator 기본 계정 이름을 변경하거나 강화된 비밀번호를 적용한 경우"
$criteria_bad = "Administrator 기본 계정 이름을 변경하지 않거나 단순 비밀번호를 적용한 경우"
$remediation = "Administrator 기본 계정 이름 변경 및 보안성이 있는 비밀번호 설정"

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
