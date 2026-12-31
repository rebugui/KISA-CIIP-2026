

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-03
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 불필요한 계정 제거
# @Description : 불필요한 계정 제거를 통해 시스템 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# Parameters
$ITEM_ID = "W-03"
$ITEM_NAME = "불필요한 계정 제거"
$SEVERITY = "상"
$CATEGORY = "1.계정관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '계정별 담당자와 업무 용도를 승인 목록 및 퇴직·전직 기록과 대조하세요. 도메인 계정은 도메인 담당자의 자료도 확인하세요.'
Start-CiipCommandLog
$commandExecuted = ''
try {
    try {
        $accounts = @(Invoke-CiipCommand { Get-LocalUser -ErrorAction Stop } | Select-Object Name, Enabled, LastLogon)
        $localLogon = $true
    } catch {
        $localLogon = $false
        $accounts = @(Invoke-CiipCommand { Get-WmiObject -Class Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop } |
            Select-Object Name, @{Name='Enabled'; Expression={if ($_.Disabled -is [bool]) { !$_.Disabled }}}, @{Name='LastLogon'; Expression={$null}})
    }
    $lines = foreach ($account in $accounts | Sort-Object Name) {
        $enabled = if ($account.Enabled -isnot [bool]) { '확인 불가' } elseif ($account.Enabled) { '활성' } else { '비활성' }
        $logon = if ($account.LastLogon -is [datetime]) { $account.LastLogon.ToString('yyyy-MM-dd HH:mm:ss') }
            elseif ($localLogon -and $null -eq $account.LastLogon) { '기록 없음' }
            else { '확인 불가' }
        "- $($account.Name): 상태 $enabled, 마지막 로그온 $logon"
    }
    $commandOutput = (@("- 조회된 로컬 계정: $($accounts.Count)개") + @($lines)) -join "`n"
} catch {
    $commandOutput = "- 로컬 계정: 확인 불가 (목록 조회 실패)"
}

# 2. lib를 통한 결과 저장
$purpose = "퇴직, 전직, 휴직 등의 이유로 사용하지 않는 계정, 불필요한 계정 및 의심스러운 계정을 삭제하여, 일반적으로 로그인이 필요치 않은 해당 계정들을 통한 로그인을 차단하고, 계정의 패스워드 추측 공격 시도를 차단하기 위함"
$threat = "관리되지 않은 불필요한 계정은 장기간 비밀번호가 변경되지 않아 무차별 대입 공격(Brute Force Attack)이나 비밀번호 추측 공격(Password Guessing Attack)의 가능성이 존재하며, 또한 이런 공격으로 계정 정보가 유출되어도 유출 사실을 인지하기 어려워 초기 대응이 불가능한 위험이 존재함"
$criteria_good = "불필요한 계정이 존재하지 않는 경우"
$criteria_bad = "불필요한 계정이 존재하는 경우"
$remediation = "현재 계정 현황 확인 후 불필요한 계정 삭제"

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
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

# run_all 모드가 아닐 때만 완료 메시지 출력
if (-not (Test-RunallMode)) {
    Write-Host ""
    Write-Host "진단 완료: $ITEM_ID ($finalResult)"
}

exit 0
