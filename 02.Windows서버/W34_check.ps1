# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-34
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 중
# @Title       : Telnet 서비스 비활성화
# @Description : 취약 프로토콜인 Telnet 서비스 비활성화로 인증 정보 노출 차단
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-34"
$ITEM_NAME = "Telnet 서비스 비활성화"
$SEVERITY = "중"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
    Write-Host ""
}

$finalResult = 'MANUAL'
$summary = 'Telnet 서비스 상태와 현재 허용하는 인증 방식을 확인하세요.'
$commandExecuted = '실행 없음: 운영체제 조회 전 중단'
$commandOutput = '- 운영체제 또는 Telnet 서비스: 확인 불가'
$service = @()
try {
    $os = Invoke-CiipCommand { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } -Fields ProductType,Version
    if ($os.ProductType -notin 2,3 -or -not $os.Version) { throw '서버 버전 확인 필요' }
    $version = [version]$os.Version
    $service = @(Invoke-CiipCommand { Get-Service -Name 'TlntSv[r]' -ErrorAction Stop })
    if ($service.Count -eq 0) {
        $commandOutput = "- Windows Server 버전: $version`n- TlntSvr 서비스 상태: 미설치"
        if ($version.Major -ge 10) {
            $finalResult = 'N/A'
            $summary = 'Windows Server 2016 이상으로 Microsoft Telnet 서버를 제공하지 않으며 해당 서비스가 없습니다.'
        } else {
            $finalResult = 'GOOD'
            $summary = '로컬 Microsoft Telnet 서버 서비스가 설치되어 있지 않습니다.'
        }
    } elseif ($service.Count -eq 1 -and $service[0].Name -eq 'TlntSvr') {
        $commandOutput = "- Windows Server 버전: $version`n- TlntSvr 서비스 상태: $($service[0].Status)"
        if ($service[0].Status -eq 'Stopped') {
            $finalResult = 'GOOD'
            $summary = 'Telnet 서버 서비스가 중지되어 있습니다.'
        } elseif ($service[0].Status -eq 'Running') {
            $path = [IO.Path]::Combine([Environment]::SystemDirectory, 'tlntadmn.exe')
            $tool = Get-Command -Name $path -CommandType Application -ErrorAction Stop
            $settings = @(Invoke-CiipCommand { & $tool.Source 2>$null } -Native `
                -Display "& $(ConvertTo-CiipArgument $tool.Source) 2>`$null")
            if ($LASTEXITCODE -ne 0) { throw 'tlntadmn 설정 조회 실패' }
            $auth = @(foreach ($line in $settings) {
                if ($line -match '^\s*(?:Authentication Mechanism|인증 메커니즘|인증 방식)\s*:\s*(.*?)\s*$') { $Matches[1] }
            })
            if ($auth.Count -eq 1) {
                $methods = @($auth[0] -split ',' | ForEach-Object { $_.Trim() })
                if ($methods -contains 'Password' -or $methods -contains '암호') {
                    $finalResult = 'VULNERABLE'
                    $summary = '실행 중인 Telnet 서버가 비밀번호 인증을 허용합니다.'
                } elseif ($methods.Count -eq 1 -and $methods[0] -eq 'NTLM') {
                    $finalResult = 'GOOD'
                    $summary = '실행 중인 Telnet 서버가 NTLM 인증만 허용합니다.'
                }
            }
            $commandOutput += "`n- 인증 방식: $(if ($auth.Count -eq 1 -and $auth[0]) { $auth[0] } else { '확인 불가' })"
        }
    }
} catch {
    if ($service.Count -eq 1 -and $service[0].Status -eq 'Running') {
        $commandOutput += "`n- 인증 방식: 확인 불가"
    }
}
# TlntSvr가 아닌 Telnet 서비스는 인증 방식을 알 수 없으므로 담당자가 확인한다.
try {
    $others = @(Invoke-CiipCommand { Get-CimInstance -ClassName Win32_Service -Filter "State='Running'" -ErrorAction Stop } -Fields Name,DisplayName,State,PathName |
        Where-Object {
            # 인수에 나온 이름과 클라이언트는 제외하고 서비스 실행 파일명만 확인한다.
            $exe = [regex]::Match([string]$_.PathName, '^\s*"?([^"]+?\.exe)(?="|\s|$)', 'IgnoreCase').Groups[1].Value
            $_.Name -ne 'TlntSvr' -and ($_.Name -match 'telnet' -or $_.DisplayName -match 'telnet' -or
                $exe -match '(?:^|[\\/])[^\\/]*telnet[-_ ]*(?:server|srv|svr|d)\.exe$')
        })
    $commandOutput += "`n- 실행 중인 다른 Telnet 서비스: $(if ($others.Count) { "$($others.Count)개" } else { '없음' })"
    foreach ($other in $others) { $commandOutput += "`n- 다른 Telnet 서비스: $($other.Name), 표시 이름 $($other.DisplayName), 실행 파일 $($other.PathName)" }
    if ($others.Count -and $finalResult -ne 'VULNERABLE') {
        $finalResult = 'MANUAL'
        $summary = "Telnet 서버로 추정되는 다른 서비스가 실행 중입니다($(($others | ForEach-Object { $_.Name }) -join ', ')). Telnet 서버인지, 비밀번호가 평문으로 전송되는지 확인하세요."
    }
} catch {
    $commandOutput += "`n- 실행 중인 다른 Telnet 서비스: 확인 불가"
    if ($finalResult -ne 'VULNERABLE') {
        $finalResult = 'MANUAL'
        $summary = '실행 중인 서비스 목록을 읽지 못했습니다. Microsoft Telnet 서버와 다른 Telnet 서비스가 실행 중인지 확인하세요.'
    }
}
$status = switch ($finalResult) {
    'GOOD' { '양호' }; 'VULNERABLE' { '취약' }; 'N/A' { 'N/A' }; default { '수동진단' }
}

# Define guideline variables
$purpose = "취약 프로토콜인 Telnet 서비스의 사용을 원칙적으로 금지하고, 부득이 이용할 경우 네트워크상으로 비밀번호를 전송하지 않는 NTLM 인증을 사용하도록하여 인증 정보의 노출을 차단하기 위함"
$threat = "Telnet 서비스는 평문으로 데이터를 송수신하기 때문에 비밀번호 방식으로 인증을 수행할 경우 ID 및 비밀번호가 외부로 노출될 위험이 존재함"
$criteria_good = "Telnet 서비스가 구동되어 있지 않거나 인증 방법이 NTLM인 경우"
$criteria_bad = "Telnet 서비스가 구동되어 있으며 인증 방법이 NTLM이 아닌 경우"
$remediation = "불필요시 서비스 중지/사용 안 함 설정, 사용 시 인증 방법으로 NTLM만 사용"

try {
    $ciipListeners = @(Invoke-CiipCommand {
        [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() | Where-Object { $_.Port -eq 23 } | ForEach-Object { [string]$_ }
    } -Display '[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() (23번 포트)')
    $commandOutput += "`n- 참고 TCP 23번 포트 수신: $(if ($ciipListeners.Count) { $ciipListeners -join ', ' } else { '없음' })"
} catch { $commandOutput += "`n- 참고 TCP 23번 포트 수신: 확인 불가" }
try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $commandOutput += Get-CiipRegistryNote 'HKLM:\SOFTWARE\Microsoft\TelnetServer\1.0' SecurityMechanism 'Telnet 서버 인증 저장값'
} catch { $commandOutput += "`n- 참고 Telnet 서버 인증 저장값: 확인 불가" }

# Save results using lib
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

exit 0
