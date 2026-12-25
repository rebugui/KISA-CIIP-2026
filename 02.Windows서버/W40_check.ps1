# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-40
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : 정책에 따른 시스템로깅 설정
# @Description : 감사 정책 설정으로 유사시 책임 추적을 위한 로그 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-40"
$ITEM_NAME = "정책에 따른 시스템로깅 설정"
$SEVERITY = "중"
$CATEGORY = "4.로그관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}
Write-Host ""

# 1. Run diagnostic
try {
    # Get audit policy using auditpol command
    $auditOutput = auditpol /get /category:* /r 2>&1
    $exitCode = $LASTEXITCODE
    $out = $auditOutput | Out-String

    # Parse the CSV output
    $auditPolicy = @($auditOutput | ConvertFrom-Csv -Delimiter ',' -Header 'MachineName','PolicyTarget','Subcategory','Guid','Setting','ExclusionSetting')

    # 가이드 권고 기준. 하위 범주는 표시 언어와 무관한 GUID(0CCE92xx)로 대응한다.
    $criteria = @(
        @{ Name = '계정 관리'; Ids = '3[5-9A]'; Success = $false }
        @{ Name = '계정 로그온 이벤트'; Ids = '3F|4[0-2]'; Success = $true }
        @{ Name = '권한 사용'; Ids = '2[89A]'; Success = $true }
        @{ Name = '디렉터리 서비스 액세스'; Ids = '3[B-E]'; Success = $false }
        @{ Name = '로그온 이벤트'; Ids = '1[5-9A-C]|4[379]'; Success = $true }
        @{ Name = '정책 변경'; Ids = '2F|3[0-4]'; Success = $true }
    )

    $unmet = @()
    $review = @()
    $matched = 0
    $out += "`n주요 감사 정책 상태:`n"
    foreach ($item in $criteria) {
        $pattern = "^\{?0CCE92($($item.Ids))-69AE-11D9-BED3-505054503030\}?$"
        $rows = @($auditPolicy | Where-Object { $_.Guid -match $pattern })
        $matched += $rows.Count
        $required = if ($item.Success) { '성공 및 실패' } else { '실패' }
        foreach ($row in $rows) {
            $out += "  - [$($item.Name), 권고: $required] $($row.Subcategory): $($row.Setting)`n"
        }
        $unknownRows = @($rows | Where-Object {
            $_.Setting -notmatch '성공|실패|Success|Failure' -and
            $_.Setting -notin '없음','감사 안 함','감사 없음','No Auditing'
        })
        $types = @('실패|Failure')
        if ($item.Success) { $types += '성공|Success' }
        $missing = $false
        $partial = $false
        foreach ($type in $types) {
            $hit = @($rows | Where-Object { $_.Setting -match $type }).Count
            if (-not $hit -and -not $unknownRows.Count) { $missing = $true }
            elseif ($hit -ne $rows.Count) { $partial = $true }
        }
        if (-not $rows.Count -or $unknownRows.Count) { $review += $item.Name }
        elseif ($missing) { $unmet += $item.Name }
        elseif ($partial) { $review += $item.Name }
    }

    if ($exitCode -or -not $matched) {
        $finalResult = "MANUAL"
        $summary = "진단 실패: 수동으로 감사 정책 확인 필요"
        $status = "수동진단"
    } elseif ($unmet.Count) {
        $finalResult = "VULNERABLE"
        $summary = "감사 정책 권고 기준에 따라 감사 설정이 되어 있지 않음 (미충족 항목: $($unmet -join ', '))"
        $status = "취약"
    } elseif ($review.Count) {
        $finalResult = "MANUAL"
        $summary = "일부 하위 범주의 감사 설정을 권고 기준과 대조하세요. ($($review -join ', '))"
        $status = "수동진단"
    } else {
        $finalResult = "GOOD"
        $summary = "감사 정책 권고 기준에 따라 감사 설정이 됨"
        $status = "양호"
    }
} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $out = $_.Exception.Message
}

# Define guideline variables
$purpose = "적절한 로깅 설정으로 유사 시 책임 추적을 위한 로그를 확보하기 위함"
$threat = "감사 설정이 구성되어 있지 않거나 감사 설정 수준이 너무 낮은 경우 보안 관련 문제 발생 시 원인을 파악하기 어려우며 법적 대응을 위한 충분한 증거 확보가 어려운 위험이 존재함"
$criteria_good = "감사 정책 권고 기준에 따라 감사 설정이 되어 있는 경우"
$criteria_bad = "감사 정책 권고 기준에 따라 감사 설정이 되어 있지 않은 경우"
$remediation = "이벤트에 대한 감사 설정"

# Save results using lib
Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $out `
    -CommandExecuted 'auditpol /get /category:*' `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

exit 0
