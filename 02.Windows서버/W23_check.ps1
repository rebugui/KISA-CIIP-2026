# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : W-23
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : 공유 서비스에 대한 익명 접근 제한 설정
# @Description : 공유 폴더의 익명 접근 제한으로 무단 데이터 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# Parameters
$ITEM_ID = "W-23"
$ITEM_NAME = "공유 서비스에 대한 익명 접근 제한 설정"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

$commandExecuted = '실행 없음: 서비스 조회 전 중단'
$pendingQuery = $null
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '공유 서비스의 익명 인증 설정을 확인하십시오.'
try {
    $services = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop } | Where-Object { $_.Status -eq 'Running' })
    $other = @($services | Where-Object { $_.Name -match 'ftp|filezilla|^NfsService$|^NfsServer$|^WDSServer$' -or $_.DisplayName -match 'ftp|filezilla' } | ForEach-Object { $_.Name })
    try {
        $pendingQuery = '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()'
        $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
        Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $network)
        $pendingQuery = $null
        foreach ($listener in (Invoke-CiipCommand { $network.GetActiveTcpListeners() })) {
            if ($listener.Port -in @(21, 2049)) { $other += "TCP $($listener.Port) 수신" }
        }
        foreach ($listener in (Invoke-CiipCommand { $network.GetActiveUdpListeners() })) {
            if ($listener.Port -eq 69) { $other += 'UDP 69 수신' }
        }
    } catch {
        if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
        $pendingQuery = $null
        $other += '수신 포트 확인 불가'
    }
    $shares = @()
    $exceptions = @()
    $restricted = $null
    if ('LanmanServer' -in $services.Name) {
        $shares = @(Invoke-CiipCommand { Get-SmbShare -ErrorAction Stop } | Where-Object { $_.ShareType -eq 'FileSystemDirectory' })
        if ($shares.Count) {
            $key = Invoke-CiipCommand { Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -ErrorAction Stop }
            $pendingQuery = '$key.GetValue(''RestrictNullSessAccess'')'
            $restricted = $key.GetValue('RestrictNullSessAccess')
            Add-CiipCommandResult -Display $pendingQuery -Value $restricted
            $pendingQuery = '$key.GetValue(''NullSessionShares'')'
            $names = $key.GetValue('NullSessionShares')
            Add-CiipCommandResult -Display $pendingQuery -Value $names
            $pendingQuery = $null
            if ($null -ne $names -and $names -isnot [string[]]) { throw 'NullSessionShares 형식을 확인하십시오.' }
            $exceptions = @($shares | Where-Object { $_.Name -in $names })
        }
    }
    $commandOutput = @(
        "- SMB 디스크 공유: $(if ($shares.Count) { $shares.Name -join ', ' } else { '없음' })"
        "- RestrictNullSessAccess: $(if (!$shares.Count) { '해당 없음' } elseif ($null -eq $restricted) { '값 없음' } else { $restricted })"
        "- 익명 예외 공유: $(if ($exceptions.Count) { $exceptions.Name -join ', ' } else { '없음' })"
        "- 추가 확인 서비스: $(if ($other.Count) { $other -join ', ' } else { '없음' })"
    ) -join "`n"
    if ($exceptions.Count -and $restricted -is [int] -and $restricted -eq 1) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = '현재 SMB 공유가 익명 세션 허용 예외로 설정되어 있습니다.'
    } elseif (!$other.Count -and (!$shares.Count -or ($restricted -is [int] -and $restricted -eq 1))) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '확인한 SMB 공유에 익명 세션 허용 예외가 없습니다.'
    }
} catch {
    if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
    $commandOutput = '- 공유 서비스 설정: 확인 불가'
}

# 2. lib를 통한 결과 저장
$purpose = "공유 익명 접속을 제한하여, 중요 정보의 불법 유출을 차단하기 함"
$threat = "공유 익명 접속이 허용되면 핵심 기밀 자료나 내부 정보의 불법 유출 위험이 존재함"
$criteria_good = "공유 서비스를 사용하지 않거나, 익명 인증 사용 안 함으로 설정된 경우"
$criteria_bad = "공유 서비스를 사용하거나, 익명 인증 사용함으로 설정된 경우"
$remediation = "공유 서비스를 사용하지 않는 경우 서비스 중지, 사용할 경우 익명 인증 사용 안 함 설정 적용"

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
