

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-19
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 불필요한 IIS 서비스 구동 점검
# @Description : 불필요한 IIS 서비스 구동 여부 점검으로 웹 서비스 취약점 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-19"
$ITEM_NAME = "불필요한 IIS 서비스 구동 점검"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IIS 역할 사용 목적, 담당자와 승인 근거를 확인하세요.'
$commandExecuted = '실행 없음: IIS 서비스 조회 전 중단'
try {
    $services = @(Invoke-CiipCommand { Get-Service -Name 'W3SV[C]','IISADMI[N]','FTPSV[C]','MSFTPSV[C]' -ErrorAction Stop })
    $commandOutput = @($services | ForEach-Object {
        "- $($_.Name) 상태: $($_.Status)"
        "- $($_.Name) 시작 유형: $($_.StartType)"
    }) -join "`n"
    if ($services.Count -eq 0) { $commandOutput = '- IIS 웹·FTP·관리 서비스: 없음' }
    $active = @($services | Where-Object { $_.Status -ne 'Stopped' })
    if ($active.Count -eq 0) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'IIS 웹·FTP·관리 서비스가 설치되지 않았거나 모두 중지되어 있습니다.'
    }
} catch {
    $commandOutput = '- IIS 서비스: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "불필요한 IIS 서비스가 구동 상태인지를 점검하여 제거하고, 해당 서비스가 취약점이 제거되지 않은 상태로 외부 위협에 노출되지 않도록하기 위함"
$threat = "IIS 서비스의 WEB, FTP 등 기능이 보편적으로 사용되나, 프로파일링, 서비스 거부, 불법적인 접근, 임의의 코드 실행, 정보 공개, 바이러스, 웜, 트로이 목마 등의 공격 위험이 존재함"
$criteria_good = "IIS 서비스를 사용하지 않는 경우 또는 필요에 의해 IIS 서비스를 사용하는 경우"
$criteria_bad = "IIS 서비스를 불필요하게 사용하는 경우"
$remediation = "IIS 서비스가 불필요한 경우 IIS 서비스 중지"

if (@($services | Where-Object { $_.Status -eq 'Running' }).Count) {
    try {
        $ciipSites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,Id,State,Bindings `
            -Nested @{ Bindings = @{ Collection = 'Protocol','BindingInformation' } })
        if (!$ciipSites.Count) { $commandOutput += "`n- 참고 IIS 사이트: 없음" }
        foreach ($ciipSite in $ciipSites) {
            $ciipBindings = @($ciipSite.Bindings.Collection | ForEach-Object { "$($_.Protocol) $($_.BindingInformation)" })
            $commandOutput += "`n- 참고 IIS 사이트 $($ciipSite.Name): ID=$($ciipSite.Id), 상태=$($ciipSite.State), 바인딩=$($ciipBindings -join ', ')"
        }
    } catch { $commandOutput += "`n- 참고 IIS 사이트: 확인 불가" }
}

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
