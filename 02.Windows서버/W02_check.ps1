

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-02
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : Guest 계정 비활성화
# @Description : Guest 계정 비활성화로 무단 로그인 접근 방지 및 시스템 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-02"
$ITEM_NAME = "Guest 계정 비활성화"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

Start-CiipCommandLog
$commandExecuted = ''
try {
    $accounts = @(Invoke-CiipCommand { Get-LocalUser -ErrorAction Stop } | Where-Object {
        [string]$_.SID -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-501$'
    })
    if ($accounts.Count -ne 1 -or $accounts[0].Enabled -isnot [bool]) {
        throw 'RID 501 기본 Guest 계정 한 개와 활성 상태를 확인할 수 없습니다.'
    }
    $guest = $accounts[0]
    $commandOutput = "- RID 501 계정 이름: $($guest.Name)`n- 계정 상태: $(if ($guest.Enabled) { '활성' } else { '비활성' })"
    if ($guest.Enabled) {
        $finalResult = "VULNERABLE"
        $summary = "기본 Guest 계정이 활성화되어 있습니다."
        $status = "취약"
    } else {
        $finalResult = "GOOD"
        $summary = "기본 Guest 계정이 비활성화되어 있습니다."
        $status = "양호"
    }
} catch {
    $finalResult = "MANUAL"
    $status = "수동진단"
    $summary = "계정 관리 도구에서 SID가 RID 501로 끝나는 기본 Guest 계정의 사용 여부를 확인하세요."
    $commandOutput = "- RID 501 계정 상태: 확인 불가"
}

# 2. lib를 통한 결과 저장
$purpose = "Guest 계정을 비활성화하여 불특정 다수의 임시적인 시스템 접근을 차단하기 위함"
$threat = "Guest 계정은 시스템에 임시로 액세스해야 하는 사용자용 계정으로, 해당 계정을 사용하여 권한 없는 사용자가 시스템에 익명으로 액세스할 수 있으므로 비인가자 접근, 정보 유출 등 보안 위험이 존재함"
$criteria_good = "Guest 계정이 비활성화되어 있는 경우"
$criteria_bad = "Guest 계정이 활성화되어 있는 경우"
$remediation = "Guest 계정 비활성화"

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
