# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-16
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 하
# @Title       : 웹서버헤더정보노출제한
# @Description : HTTP 응답 헤더에서 Server, X-Powered-By 등 서버 정보를 제거하거나 제한하여 정보 유출을 방지합니다. 서버 버전 정보 노출 시 공격자가 해당 버전의 취약점을 악용한 공격이 가능해집니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([string[]]$HeaderPath)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\..\lib"
. "${LIB_DIR}\result_manager.ps1"

$ITEM_ID = "WEB-16"
$ITEM_NAME = "웹서버헤더정보노출제한"
$SEVERITY = "하"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

if (-not $HeaderPath -and $env:CIIP_IIS_RESPONSE_HEADERS) {
    $configuredPaths = $env:CIIP_IIS_RESPONSE_HEADERS
    if ($configuredPaths.TrimStart().StartsWith("[")) {
        try {
            $paths = @(ConvertFrom-Json -InputObject $configuredPaths -ErrorAction Stop)
            if ($paths.Count -gt 0 -and @($paths | Where-Object {
                $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_)
            }).Count -eq 0) {
                $HeaderPath = $paths
            }
        } catch {
            $HeaderPath = @()
        }
    } else {
        $HeaderPath = @($configuredPaths)
    }
}
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS 바인딩별 정상 응답과 오류 응답의 헤더 증적을 확인하세요."
$commandExecuted = "saved HTTP response header review"
$commandOutput = ""

if ($HeaderPath) {
    $python = Get-Command python3, python -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($python) {
        $parser = Join-Path $LIB_DIR "web_response_headers.py"
        try {
            $scan = & $python.Source $parser @HeaderPath 2>$null
            if ($LASTEXITCODE -eq 0 -and "$scan" -match '^(GOOD|VULNERABLE|MANUAL) ([0-9]+) ([0-9]+) ([0-9]+)$') {
                $finalResult = $Matches[1]
                $commandOutput = "확인한 증적 $($Matches[2])개, 서버 정보 노출 $($Matches[3])건, 확인 필요 $($Matches[4])개"
                if ($finalResult -eq "GOOD") {
                    $status = "양호"
                    $summary = "제공된 정상 및 오류 응답 헤더에서 버전이나 운영체제 정보가 보이지 않습니다."
                } elseif ($finalResult -eq "VULNERABLE") {
                    $status = "취약"
                    $summary = "응답 헤더에 서버 버전, 운영체제 또는 실행 환경 식별 정보가 노출됩니다."
                }
            }
        } catch {
            $commandOutput = "응답 헤더 증적을 분석할 수 없습니다."
        }
    } else {
        $commandOutput = "응답 헤더 증적 분석에는 Python 3이 필요합니다."
    }
}

# 가이드라인 변수
$purpose = 'HTTP 응답 헤더에서 웹 서버 버전 및 종류,OS 정보 등 웹 서버와 관련된 정보가 불필요하게 노출되는 것을 최소화하기 위함'
$threat = '웹 서버 및 OS 정보가 노출될 경우 공격자에 의해 해당 버전의 알려진 취약점을 이용하여 시스템 구조와 특성 노출 및 해당 취약점을 통한 공격의 위험이 존재함'
$criteria_good = 'HTTP 응답 헤더에서 웹 서버 정보가 노출되지 않는 경우'
$criteria_bad = 'HTTP 응답 헤더에서 웹 서버 정보가 노출되는 경우'
$remediation = '응답 헤더에 표시되는 정보를 최소한으로 제한하여 설정'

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
