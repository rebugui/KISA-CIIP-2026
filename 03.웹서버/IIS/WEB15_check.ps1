# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-15
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스의 불필요한 스크립트 매핑 제거
# @Description : IIS 처리기 매핑을 수집해 업무 승인 목록과 대조할 증거를 제공합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 플랫폼 공통 보고 모듈 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-15"
$ITEM_NAME = "웹 서비스의 불필요한 스크립트 매핑 제거"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = ''
$evidence = New-Object 'System.Collections.Generic.List[string]'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사이트·애플리케이션별 처리기 매핑과 업무 승인 목록을 대조하세요. 확장자만으로 불필요 여부를 확정할 수 없습니다.'
try {
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name)
    if (!$sites.Count) { $evidence.Add('- IIS 사이트: 없음 또는 조회 범위 확인 필요') }
    foreach ($site in $sites) {
        $siteName = [string]$site.Name
        if (!$siteName) { $evidence.Add('- 매핑 조회 범위: 확인 필요 (사이트 이름 없음)'); continue }
        try {
            $display = "Get-WebConfiguration -Filter '/system.webServer/handlers' -Location $(ConvertTo-CiipArgument $siteName) -ErrorAction Stop"
            try {
                $config = Get-WebConfiguration -Filter '/system.webServer/handlers' -Location $siteName -ErrorAction Stop
            } catch {
                Add-CiipCommandResult -Display $display -Value $null -Errors $_
                throw
            }
            $rows = [Collections.Generic.List[object]]::new()
            $rows.Add('(표시 속성: name, path, verb, modules, scriptProcessor 실행 파일 경로와 인자)')
            if ($null -eq $config) {
                $rows.Add('(출력 없음)')
                Add-CiipCommandResult -Display $display -Value $rows
            }
            if ($null -eq $config) { throw '처리기 구성 없음 또는 조회 실패' }
            $handlers = @($config.Collection)
            $evidence.Add("- [$siteName] 처리기: $($handlers.Count)개")
            $index = 0
            foreach ($handler in $handlers) {
                $index++
                $handlerName = if ($handler.name) { $handler.name } else { '확인 불가' }
                $pattern = if ($handler.path) { $handler.path } else { '확인 불가' }
                $evidence.Add("- [$siteName] 처리기 [$handlerName] 경로 패턴: $pattern")
                $rows.Add("[$index]")
                foreach ($key in 'name','path','verb','modules') {
                    $value = Format-CiipValue $handler.$key
                    $rows.Add("${key}: $value")
                }
                $processor = [string]$handler.scriptProcessor -split '\|', 2
                $exe = if ($processor[0]) { $processor[0] } else { '없음' }
                $arguments = if ($processor.Count -gt 1 -and $processor[1]) { $processor[1] } else { '없음' }
                $rows.Add("처리 프로그램: $exe")
                $rows.Add("인자: $arguments")
            }
            if (!$handlers.Count) { $rows.Add('처리기: 0개') }
            Add-CiipCommandResult -Display $display -Value $rows
        } catch { $evidence.Add("- [$siteName] 처리기 매핑: 조회 실패 ($($_.Exception.GetType().Name))") }
    }
} catch { $evidence.Add("- IIS 사이트: 조회 실패 ($($_.Exception.GetType().Name))") }
$evidence.Add('- 확인 범위: 사이트 루트의 처리기 매핑만 조회 대상입니다. 하위 애플리케이션별 추가·변경 매핑은 별도로 확인하세요.')
$commandOutput = $evidence -join "`n"

# 가이드라인 변수
$purpose = '웹 서비스에서 사용하지 않는 불필요 스크립트 매핑이 존재하는지 점검하여 잠재적 보안 위협을 방지하기 위함'
$threat = '웹 서비스에서 불필요한 스크립트 매핑을 제거하지 않은 경우, 버퍼오버플로우(Buffer Overflow), 서비스 거부 공격(Denial of Service), 크로스 사이트 스크립팅(Cross Site Scripting) 등의 공격 위험이 존재함'
$criteria_good = '불필요한 스크립트 매핑이 존재하지 않는 경우'
$criteria_bad = '불필요한 스크립트 매핑이 존재하는 경우'
$remediation = '불필요한 스크립트 매핑 존재 여부 점검 및 제거 설정'

# 결과 저장
Save-DualResult -ItemId "${ITEM_ID}" `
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

exit 0
