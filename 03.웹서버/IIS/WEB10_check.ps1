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
# @Title       : 불필요한 프록시 설정 제한
# @Description : 불필요한 프록시 설정(Reverse Proxy, Application Request Routing)을 제한하여 내부 네트워크 정보 노출 및 무단 접근을 방지합니다. 프록시가 활성화되면 공격자가 내부망 정보를 획득하거나 프록시 서버를 악용할 수 있는 보안 위협이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-10"
$ITEM_NAME = "불필요한 프록시 설정 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = ''
$commandOutput = ''
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = 'IIS 프록시 구성과 대상 사이트의 전달 규칙 및 업무상 필요 여부를 확인하세요.'
try {
    try {
        $loaded = Import-Module WebAdministration -ErrorAction Stop
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $loaded
    } catch {
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $null -Errors $_
        throw
    }
    $modules = @(Invoke-CiipCommand { Get-WebGlobalModule -ErrorAction Stop } -Fields Name,Image)
    $names = @($modules | ForEach-Object { [string]$_.Name })
    $arr = @($modules | Where-Object {
        $_.Name -match '^ApplicationRequestRouting(?:_x(?:64|86))?$' -or
        ($_.Image -split '[\\/]')[-1] -eq 'requestRouter.dll'
    })
    $commandOutput = "- 전역 모듈: $($modules.Count)개`n- ARR 모듈: $($arr.Count)개"
    foreach ($module in $modules) {
        $label = if ($module.Name) { $module.Name } else { '이름 확인 불가' }
        $commandOutput += "`n- 전역 모듈 [$label] ARR: $(if ($module -in $arr) { '예' } elseif ($module.Name -and $module.Image) { '아니요' } else { '확인 불가' })"
    }
    $disabled = $false
    if ($arr.Count) {
        $property = Invoke-CiipCommand { Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop } -Fields Value
        $commandOutput += "`n- ARR 프록시: $(if ($property.Value -isnot [bool]) { '확인 불가' } elseif ($property.Value) { '켜짐' } else { '꺼짐' })"
        $disabled = $property.Value -is [bool] -and !$property.Value
        if ($property.Value -is [bool] -and $property.Value) {
            $commandOutput += "`n- 전달 대상 주소: 접속 정보가 있을 수 있어 표시하지 않음"
            foreach ($site in @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name)) {
                $rules = Invoke-CiipCommand { Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $site.Name -Filter 'system.webServer/rewrite/rules' -ErrorAction Stop } `
                    -Display "Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(ConvertTo-CiipArgument $site.Name) -Filter 'system.webServer/rewrite/rules' -ErrorAction Stop" `
                    -Fields Collection -Nested @{Collection=@{name=$null; action=@{type=$null}}}
                foreach ($rule in $rules.Collection) {
                    if ($rule.action.type -eq 'Rewrite') {
                        $httpTarget = [bool]($rule.action.url -match '^https?://')
                        Add-CiipCommandResult -Display '[bool]($rule.action.url -match ''^https?://'')' -Value $httpTarget
                        if ($httpTarget) { $commandOutput += "`n- [$($site.Name)] 전달 규칙: $($rule.name)" }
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
} catch {
    if ($commandOutput) { $commandOutput += "`n" }
    $commandOutput += "- IIS 프록시: 조회 실패 ($($_.Exception.GetType().Name))"
}

# 가이드라인 변수
$purpose = '불필요한 Proxy 설정을 제한하여 자원 낭비 예방 및 관리의 복잡성을 감소시키며, 중간자 공격 등의 해킹 공격으로부터 시스템 관련 정보가 노출되거나 악용되는 것을 방지하기 위함'
$threat = '불필요한 Proxy 설정을 제한하지 않는 경우 공격자가 Proxy 서버를 이용하여 원래 의도되지 않은 방식으로 시스템에 접근하거나 시스템 관련 정보가 유출될 위험이 존재함'
$criteria_good = '불필요한 Proxy 설정을 제한한 경우'
$criteria_bad = '불필요한 Proxy 설정을 제한하지 않은 경우'
$remediation = '불필요한 Proxy 설정 존재 여부 점검 및 제한 설정'

# 결과 저장
try {
    $proxySites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,PhysicalPath)
    if (!$proxySites.Count) { $commandOutput += "`n- 참고 사이트 web.config: 없음" }
    foreach ($proxySite in $proxySites) {
        $proxyFile = '경로 미확인'
        try {
            $proxyRoot = [Environment]::ExpandEnvironmentVariables([string]$proxySite.PhysicalPath)
            if ($proxyRoot -notmatch '^(?:[A-Za-z]:[\\/]|/(?!/))' -or $proxyRoot -match '[@?]|://') { throw '로컬 경로 확인 불가' }
            $proxyFile = [IO.Path]::Combine($proxyRoot, 'web.config')
            $proxyNotes = @(Invoke-CiipCommand {
                $options = New-Object System.Xml.XmlReaderSettings
                $options.XmlResolver = $null
                $options.DtdProcessing = 'Prohibit'
                $options.MaxCharactersInDocument = 8388608
                $stream = [IO.File]::OpenRead($proxyFile)
                try {
                    $reader = [Xml.XmlReader]::Create($stream, $options)
                    try {
                        $parents = @{}
                        while ($reader.Read()) {
                            if ($reader.NodeType -ne 'Element') { continue }
                            $prefix = if ($reader.Depth) { $parents[($reader.Depth - 1)] + '/' } else { '' }
                            $parents[$reader.Depth] = $prefix + $reader.Name
                            if ($prefix -notin 'configuration/system.webServer/','configuration/location/system.webServer/') {
                                if ($reader.Name -ne 'rule' -or $prefix -notmatch '^configuration/(location/)?system[.]webServer/rewrite/(rules|outboundRules|globalRules)/$') { continue }
                            } elseif ($reader.Name -notin 'proxy','rewrite','reverseproxy','arr') { continue }
                            $switchValue = $reader.GetAttribute('enabled')
                            [pscustomobject]@{
                                Element = $reader.LocalName
                                Enabled = if ($null -eq $switchValue) { '미지정' } elseif ($switchValue -in 'true','false','0','1') { $switchValue } else { '확인 불가' }
                            }
                        }
                    } finally { $reader.Dispose() }
                } finally { $stream.Dispose() }
            } -Fields Element,Enabled)
            if (!$proxyNotes.Count) { $commandOutput += "`n- 참고 [$proxyFile] 프록시·재작성: 없음" }
            foreach ($proxyNote in $proxyNotes) {
                $commandOutput += "`n- 참고 [$proxyFile] $($proxyNote.Element): enabled=$($proxyNote.Enabled)"
            }
        } catch [System.IO.FileNotFoundException] {
            $commandOutput += "`n- 참고 [$proxyFile] 프록시·재작성: 파일 없음"
        } catch {
            $commandOutput += "`n- 참고 [$proxyFile] 프록시·재작성: 확인 불가"
        }
    }
} catch {
    $commandOutput += "`n- 참고 사이트 web.config: 확인 불가"
}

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
