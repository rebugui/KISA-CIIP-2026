# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-57
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 하
# @Title       : 로그온 시 경고 메시지 설정
# @Description : 로그온 시 경고 메시지 설정으로 사용자에게 경각심 고취
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-57"
$ITEM_NAME = "로그온 시 경고 메시지 설정"
$SEVERITY = "하"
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

# 1. Check logon warning message settings
$policyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$commandExecuted = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $policyPath) -ErrorAction Stop"
try {
    $legalNotice = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $policyPath -ErrorAction Stop } -Display $commandExecuted -Fields LegalNoticeCaption,LegalNoticeText
    $caption = $legalNotice.LegalNoticeCaption
    $text = $legalNotice.LegalNoticeText
    if (($null -ne $caption -and $caption -isnot [string]) -or
        ($null -ne $text -and $text -isnot [string] -and $text -isnot [string[]])) {
        throw '경고 메시지 제목 또는 내용의 레지스트리 형식을 확인하십시오.'
    }
    $hasCaption = [string]$caption -match '[^\s\p{Cc}\p{Cf}]'
    $hasText = ($text -join ' ') -match '[^\s\p{Cc}\p{Cf}]'
    $commandOutput = "- 경고 메시지 제목: $(if ($hasCaption) { '설정' } else { '미설정' })`n- 경고 메시지 내용: $(if ($hasText) { '설정' } else { '미설정' })"

    if ($hasCaption) { $commandOutput += "`n- LegalNoticeCaption: $(Format-CiipValue $caption)" }
    if ($hasText) { $commandOutput += "`n- LegalNoticeText: $(Format-CiipValue ($text -join ' '))" }

    if ($hasCaption -and $hasText) {
        $finalResult = "GOOD"
        $summary = "로그온 시 경고 메시지 제목 및 내용이 설정됨"
        $status = "양호"
    } else {
        $finalResult = "VULNERABLE"
        $summary = "로그온 시 경고 메시지 제목 또는 내용이 설정되지 않음"
        $status = "취약"
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $commandOutput = '- 로그온 경고 메시지: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "로그온 시 경고 메시지를 설정하여 시스템에 로그온을 시도하는 사용자들에게 관리자는 시스템의 불법적인 사용에 대하여 경고 창을 띄움으로써 경각심을 주기 위함"
$threat = "로그온 경고 메시지가 없는 경우 악의적인 사용자에게 관리자가 적절한 보안 수준으로 시스템을 보호하고 있으며, 공격자의 활동을 주시하고 있다는 생각을 상기시킬 수 없어 간접적인 공격 기회를 제공할 위험이 존재함"
$criteria_good = "로그인 경고 메시지 제목 및 내용이 설정된 경우"
$criteria_bad = "로그인 경고 메시지 제목 및 내용이 설정되어 있지 않은 경우"
$remediation = "로그인 메시지 제목 및 메시지 내용에 경고 문구 삽입"

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $commandOutput += Get-CiipRegistryNote 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' `
        @('LegalNoticeCaption','LegalNoticeText') '구형 Winlogon 저장값 (정책과 대조)'
} catch { $commandOutput += "`n- 참고 구형 Winlogon: 확인 불가" }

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
