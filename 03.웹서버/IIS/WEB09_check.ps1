# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-09
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 프로세스 권한 제한
# @Description : 웹 서비스 프로세스(IIS Application Pool)가 관리자 권한(LocalSystem, Administrator)이 아닌 최소 권한(ApplicationPoolIdentity, IIS AppPool 계정 등)으로 실행되도록 제한합니다. 웹 프로세스가 관리자 권한으로 실행될 경우 취약점 악용 시 시스템 전체 권한 탈취 위험이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-09"
$ITEM_NAME = "웹 서비스 프로세스 권한 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = '실행 없음: IIS 조회 전 중단'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '응용 프로그램 풀 ID와 실제 계정의 실효 권한을 확인하세요.'
try {
    Import-Module WebAdministration -ErrorAction Stop
    $commandExecuted = 'Get-ChildItem -LiteralPath ''IIS:\AppPools'''
    $inventory = @(Get-ChildItem -LiteralPath 'IIS:\AppPools' -ErrorAction Stop)
    $systemPool = $false
    $assigned = @(
        $commandExecuted += '; Get-Website'
        foreach ($site in @(Get-Website -ErrorAction Stop)) {
            [string]$site.applicationPool
            $commandExecuted += "; Get-WebApplication -Site '$($site.Name)'"
            foreach ($app in @(Get-WebApplication -Site $site.Name -ErrorAction Stop)) {
                [string]$app.applicationPool
            }
        }
    )
    $poolNames = @($inventory | ForEach-Object { [string]$_.Name })
    $review = @($assigned | Where-Object { !$_ -or $_ -notin $poolNames }).Count -gt 0
    $pools = @($inventory | Where-Object { $_.Name -in $assigned })
    $details = foreach ($pool in $pools) {
        $identity = [string]$pool.processModel.identityType
        $account = [string]$pool.processModel.userName
        if ($identity -in 'LocalSystem','0') { $systemPool = $true }
        if ($identity -notin 'ApplicationPoolIdentity','4') { $review = $true }
        "Pool=$($pool.Name) Identity=$identity Account=$account"
    }
    $commandOutput = "사이트 또는 응용프로그램에 할당된 풀 수: $($pools.Count)`n" + ($details -join "`n")
    if (!$systemPool -and $pools.Count) {
        $commandExecuted += '; Get-LocalGroupMember -SID ''S-1-5-32-544'''
        $members = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop)
        foreach ($pool in $pools) {
            $identity = [string]$pool.processModel.identityType
            $account = [string]$pool.processModel.userName
            $virtual = $identity -in 'ApplicationPoolIdentity','4'
            # '.\계정'과 도메인 없는 이름은 로컬 계정 이름과 같은 형식으로 비교한다.
            if ($account -match '^(\.\\)?([^\\@]+)$') { $account = "$env:COMPUTERNAME\$($Matches[2])" }
            $manualMembership = $pool.processModel.manualGroupMembership
            $poolName = "IIS APPPOOL\$($pool.Name)"
            foreach ($member in $members) {
                if (($virtual -and $member.Name -eq $poolName) -or
                    ($identity -in 'SpecificUser','3' -and $account -and $account -eq $member.Name) -or
                    ($virtual -and $manualMembership -is [bool] -and !$manualMembership -and
                        [string]$member.SID -eq 'S-1-5-32-568')) {
                    $systemPool = $true
                    $commandOutput += "`n관리자 그룹 직접 권한 확인: $($pool.Name)"
                } elseif ($member.ObjectClass -eq 'Group') {
                    $review = $true
                }
            }
        }
    }
    if ($systemPool) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'LocalSystem 또는 관리자 그룹 권한으로 구성된 응용 프로그램 풀이 있습니다.'
    } elseif ($pools.Count -gt 0 -and !$review) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '조회한 모든 풀이 가이드 권장 전용 ID(ApplicationPoolIdentity)로 구성되어 있습니다.'
    }
} catch { $commandOutput += "`n응용 프로그램 풀 또는 계정 권한 조회 실패: $($_.Exception.Message)" }

# 가이드라인 변수
$purpose = '웹 프로세스가 웹 서비스 운영에 필요한 최소한의 권한만을 갖도록 제한함으로써 웹 사이트 방문자가 웹 서비스의 취약점을 이용해 시스템에 대한 어떤 권한도 획득할 수 없도록하여 침해 사고 발생 시 피해 범위 확산을 방지하기 위함'
$threat = '웹 프로세스 권한을 제한하지 않은 경우, 웹 사이트 방문자가 웹 서비스의 취약점을 이용하여 시스템 권한을 획득할 수 있으며, 웹 취약점을 통해 접속 권한을 획득한 경우에는 관리자 권한을 획득하여 서버에 접속 후 정보의 변경, 훼손 및 유출될 위험이 존재함'
$criteria_good = '웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정이 아닌 운영에 필요한 최소한의 권한을 가진 별도의 계정으로 구동되고 있는 경우'
$criteria_bad = '웹 프로세스(웹 서비스)가 관리자 권한이 부여된 계정으로 구동되고 있는 경우'
$remediation = '웹 서비스 프로세스 구동 시 관리자 권한이 아닌 운영에 필요한 최소한의 권한을 가진 계정으로 구동 설정'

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
