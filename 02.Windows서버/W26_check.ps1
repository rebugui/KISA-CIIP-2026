# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-26
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : RDS(Remote Data Services)제거
# @Description : RDS(Remote Data Services) 서비스/기능 제거로 레거시 데이터 접속 취약점 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-26"
$ITEM_NAME = "RDS(Remote Data Services)제거"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$finalResult = 'MANUAL'
$summary = '운영체제, IIS 사용 여부, 기본 사이트 MSADC 가상 디렉터리와 ADCLaunch 등록을 확인하세요.'
$commandExecuted = '실행 없음: 운영체제 조회 전 중단'
$evidence = @()
try {
    $os = Invoke-CiipCommand { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } -Fields ProductType,Version,ServicePackMajorVersion
    if ($os.ProductType -notin 2,3 -or -not $os.Version) { throw 'Windows 서버 정보 필요' }
    $version = [version]$os.Version
    $sp = $os.ServicePackMajorVersion
    $evidence += "- Windows Server 버전: $version"
    $evidence += "- 서비스 팩: $(if ($null -eq $sp) { '확인 불가' } else { $sp })"
    if ($version.Major -ge 6) {
        $finalResult = 'GOOD'
        $summary = 'Windows Server 2008 이상 버전으로 가이드의 양호 조건을 충족합니다.'
    } elseif (($version.Major -eq 5 -and $version.Minor -eq 0 -and $sp -ge 4) -or
              ($version.Major -eq 5 -and $version.Minor -eq 2 -and $sp -ge 2)) {
        $finalResult = 'GOOD'
        $summary = '설치된 서비스 팩이 가이드의 양호 조건을 충족합니다.'
    } else {
        $running = $null
        try {
            $service = @(Invoke-CiipCommand { Get-Service -Name 'W3SV[C]' -ErrorAction Stop })
            if ($service.Count -eq 0) { $running = $false }
            elseif ($service.Count -eq 1 -and $service[0].Name -eq 'W3SVC') {
                if ($service[0].Status -eq 'Stopped') { $running = $false }
                if ($service[0].Status -eq 'Running') { $running = $true }
            }
        } catch { $evidence += '- W3SVC 상태: 확인 불가' }
        $mapping = $null
        $registration = $null
        if ($running -ne $false) {
            try {
                $sites = @(Invoke-CiipCommand { Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsWebServerSetting -ErrorAction Stop } -Fields Name,ServerComment)
                $default = @($sites | Where-Object { $_.Name -eq 'W3SVC/1' -and $_.ServerComment -in 'Default Web Site','기본 웹 사이트' })
                if ($default.Count -eq 1) {
                    $dirs = @(Invoke-CiipCommand { Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsWebVirtualDirSetting -ErrorAction Stop } -Fields Name)
                    $names = @($dirs | ForEach-Object { $_.Name })
                    if ($names -contains 'W3SVC/1/ROOT/MSADC') { $mapping = $true }
                    elseif ($names -contains 'W3SVC/1/ROOT' -and $names -notcontains $null -and $names -notcontains '') { $mapping = $false }
                }
            } catch { $evidence += '- IIS 기본 사이트 가상 디렉터리: 확인 불가' }
            try {
                $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC\Parameters\ADCLaunch' -ErrorAction Stop }
                $matchesFound = @(Invoke-CiipCommand { $key.GetSubKeyNames() } | Where-Object { $_ -in 'RDSServer.DataFactory','AdvancedDataFactory','VbBusObj.VbBusObjCls' })
                $registration = ($matchesFound.Count -gt 0)
            } catch [System.Management.Automation.ItemNotFoundException] { $registration = $false }
            catch { $evidence += '- ADCLaunch 조회: 확인 불가' }
        }
        $evidence += "- IIS 실행: $(if ($null -eq $running) { '확인 불가' } elseif ($running) { '실행 중' } else { '미실행' })"
        if ($running -ne $false) {
            $evidence += "- 기본 사이트 MSADC 매핑: $(if ($null -eq $mapping) { '확인 불가' } elseif ($mapping) { '있음' } else { '없음' })"
            $evidence += "- ADCLaunch 대상 등록: $(if ($null -eq $registration) { '확인 불가' } elseif ($registration) { '있음' } else { '없음' })"
        }
        if ($running -eq $false -or $mapping -eq $false -or $registration -eq $false) {
            $finalResult = 'GOOD'
            $summary = 'IIS 미사용 또는 Remote Data Services 구성 요소 제거를 확인했습니다.'
        } elseif ($running -eq $true -and $mapping -eq $true -and $registration -eq $true -and
                  ($version.Major -eq 4 -or ($version.Major -eq 5 -and $version.Minor -in 0,2 -and $null -ne $sp))) {
            $finalResult = 'VULNERABLE'
            $summary = '가이드 대상 구버전 서버에서 IIS가 실행 중이며 기본 사이트 MSADC와 ADCLaunch 등록이 남아 있습니다.'
        }
    }
} catch { $evidence += '- Windows 서버 정보: 확인 불가' }
$status = switch ($finalResult) { 'GOOD' { '양호' }; 'VULNERABLE' { '취약' }; default { '수동진단' } }
$commandOutput = $evidence -join "`n"

# 2. lib를 통한 결과 저장
$purpose = "취약한 RDS 서비스를 제거하여 불법적인 원격 공격을 차단하기 위함"
$threat = "취약한 플랫폼의 RDS가 사용되는 경우 서비스 거부 공격이나 원격에서 관리자 권한으로 임의의 명령을 실행할 수 있는 위험이 존재함"
$criteria_good = "다음 중 한 가지라도 해당하는 경우 1. IIS를 사용하지 않는 경우 2. Windows2008 이상 버전을 사용하는 경우 3. Windows 2000 서비스 팩 4, Windows2003 서비스 팩 2 이상 설치된 경우 4. 기본 웹 사이트에 MSADC 가상 디렉터리가 존재하지 않는 경우 5. 해당 레지스트리값이 존재하지 않는 경우"
$criteria_bad = "양호 기준에 한 가지도 해당하지 않는 경우"
$remediation = "사용하지 않는 경우 IIS 서비스 중지/사용 안 함, 사용할 경우 레지스트리 키 값 제거 또는 관련 패치 적용"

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
