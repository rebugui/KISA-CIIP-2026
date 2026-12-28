# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-10
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 불필요한 프 록 시 설정 제한
# @Description : 불필요한 프록시 설정(Reverse Proxy, Application Request Routing)을 제한하여 내부 네트워크 정보 노출 및 무단 접근을 방지합니다. 프록시가 활성화되면 공격자가 내부망 정보를 획득하거나 프록시 서버를 악용할 수 있는 보안 위협이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-10"
$ITEM_NAME = "불필요한 프 록 시 설정 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = '실행 없음: IIS 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IIS 프록시 구성과 대상 사이트의 전달 규칙 및 업무상 필요 여부를 확인하세요.'
try {
    Import-Module WebAdministration -ErrorAction Stop
    $commandExecuted = 'Get-WebGlobalModule'
    $modules = @(Get-WebGlobalModule -ErrorAction Stop)
    $names = @($modules | ForEach-Object { [string]$_.Name })
    $arr = @($modules | Where-Object {
        $_.Name -match '^ApplicationRequestRouting(?:_x(?:64|86))?$' -or
        ($_.Image -split '[\\/]')[-1] -eq 'requestRouter.dll'
    })
    $commandOutput = "전역 모듈 $($modules.Count)개, ARR 모듈 $($arr.Count)개"
    $disabled = $false
    if ($arr.Count) {
        $commandExecuted += '; Get-WebConfigurationProperty -PSPath ''MACHINE/WEBROOT/APPHOST'' -Filter ''system.webServer/proxy'' -Name enabled'
        $property = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop
        $commandOutput += "`nARR proxy enabled=$($property.Value)"
        $disabled = $property.Value -is [bool] -and !$property.Value
        if ($property.Value -is [bool] -and $property.Value) {
            $commandExecuted += '; Get-Website'
            foreach ($site in @(Get-Website -ErrorAction Stop)) {
                $commandExecuted += "; Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location '$($site.Name)' -Filter 'system.webServer/rewrite/rules'"
                $rules = Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site.Name -Filter 'system.webServer/rewrite/rules' -ErrorAction Stop
                foreach ($rule in $rules.Collection) {
                    if ($rule.action.type -eq 'Rewrite' -and $rule.action.url -match '^https?://') {
                        $commandOutput += "`n사이트=$($site.Name) 전달 규칙=$($rule.name)"
                    }
                }
            }
        }
    }
    if ($modules.Count -gt 0 -and '' -notin $names -and (!$arr.Count -or $disabled)) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'IIS ARR 프록시 모듈이 미설치 상태이거나 서버 프록시 기능이 비활성입니다.'
    }
} catch { $commandOutput += "`nIIS 프록시 조회 실패: $($_.Exception.Message)" }

# 가이드라인 변수
$purpose = '불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함'
$threat = '불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함'
$criteria_good = '불필요한 Proxy 설정을 제한한 경우'
$criteria_bad = '불필요한 Proxy 설정을 제한하지 않은 경우'
$remediation = '불필요한 Proxy 설정 존재 여부 점검 및 제한 설정'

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
