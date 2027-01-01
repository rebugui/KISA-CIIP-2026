

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : PC-09
# @Category    : PC (Personal Computer)
# @Platform    : Windows 10, 11
# @Severity    : 하
# @Title       : 브라우저 종료 시 임시 인터넷 파일 폴더의 내용을 삭제하도록 설정
# @Description : 브라우저 종료 시 임시 인터넷 파일 폴더의 내용을 삭제하여 캐시 정보 누출 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/user-item-report.ps1")
Start-CiipCommandLog

# Parameters
$ITEM_ID = "PC-09"
$ITEM_NAME = "브라우저 종료 시 임시 인터넷 파일 폴더의 내용을 삭제하도록 설정"
$SEVERITY = "하"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# 1. Check Internet Explorer temporary file deletion setting
# GP: 컴퓨터 구성 > 관리 템플릿 > Windows 구성 요소 > Internet Explorer > 인터넷 제어판 > 고급 페이지
# Reg: HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Cache, 5.0\Cache
# Policy: HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache

$commandExecuted = '실행 없음: 레지스트리 조회 전 중단'
$gpPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings\Cache'
$iePaths = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Cache',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\5.0\Cache'
$edgePath = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'

function Get-BrowserFlag([string]$Path, [string]$Name) {
    $query = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop"
    try { $key = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $Path -ErrorAction Stop } -Display $query }
    catch [System.Management.Automation.ItemNotFoundException] { return }
    if ($null -eq $key) { return }
    $property = $key.PSObject.Properties[$Name]
    if ($null -eq $property) { return }
    if ($property.Value -isnot [int] -or $property.Value -notin @(0, 1)) {
        throw "$Name 값이 예상 DWORD 범위를 벗어났습니다."
    }
    return $property.Value
}

$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '사용 중인 브라우저에서 종료 시 캐시 삭제 설정 또는 적용된 정책을 확인하세요.'
$regOutput = ''
try {
    foreach ($name in 'HKLM','HKCU') {
        $drive = Invoke-CiipCommand { Get-PSDrive -Name $name -ErrorAction Stop } -Display "Get-PSDrive -Name $name -ErrorAction Stop" -Fields Name,Provider -Nested @{ Provider = 'Name' }
        if ($drive.Provider.Name -ne 'Registry') { throw "$name 레지스트리를 확인할 수 없습니다." }
    }
    $regOutput += "- IE 컴퓨터 정책 경로: $gpPath`n"
    $ieConflict = $false
    $ie = Get-BrowserFlag $gpPath 'Persistent'
    $ieSource = 'IE 컴퓨터 정책'
    if ($null -eq $ie) {
        $ieValues = @()
        foreach ($iePath in $iePaths) {
            $value = Get-BrowserFlag $iePath 'Persistent'
            $regOutput += "- IE 현재 사용자 경로: $iePath, Persistent: $(if ($null -eq $value) { '없음' } else { $value })`n"
            if ($null -ne $value) { $ieValues += $value }
        }
        # 두 위치의 값이 다르면 어느 값이 적용되는지 정할 수 없다.
        $ieConflict = @($ieValues | Select-Object -Unique).Count -gt 1
        if ($ieValues.Count) { $ie = $ieValues[0] }
        $ieSource = 'IE 현재 사용자'
    }
    if ($null -eq $ie) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IE의 종료 시 임시 인터넷 파일 삭제 설정이 없습니다.'
        $regOutput += "- IE 컴퓨터 정책·현재 사용자 Persistent: 설정 없음`n"
    }
    $regOutput += "- Edge 정책 경로: $edgePath`n"
    $edge = Get-BrowserFlag $edgePath 'ClearBrowsingDataOnExit'
    $settings = @()
    if ($null -ne $ie) {
        $settings += ($ie -eq 0)
        if (!$ieConflict) { $regOutput += "- $ieSource Persistent: $ie`n" }
    }
    if ($null -ne $edge) {
        $regOutput += "- Edge 정책 ClearBrowsingDataOnExit: $edge`n"
    }
    $edgeEffective = $edge
    $cache = $null
    if ($edge -ne 1) {
        $cache = Get-BrowserFlag $edgePath 'ClearCachedImagesAndFilesOnExit'
        if ($null -ne $cache) {
            $edgeEffective = $cache
            $regOutput += "- Edge 정책 ClearCachedImagesAndFilesOnExit: $cache`n"
        }
    }
    if ($null -eq $edgeEffective) { $regOutput += "- Edge 종료 시 삭제 정책: 설정 없음`n" }
    if ($null -ne $edgeEffective) { $settings += ($edgeEffective -eq 1) }
    if ($ieConflict) {
        $summary = 'IE 현재 사용자의 두 설정 위치에 서로 다른 값이 있습니다. 인터넷 옵션에서 브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기 설정을 확인하세요.'
    } elseif ($null -ne $ie -and $settings.Count -gt 0 -and $settings -notcontains $false) {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = '조회된 브라우저 종료 시 삭제 설정이 활성화됐습니다.'
    } elseif ($null -ne $ie -and $ie -eq 1 -and $null -eq $edgeEffective) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IE에서 종료 시 임시 인터넷 파일을 보존하도록 명시적으로 설정했습니다.'
    } elseif ($null -ne $ie -and $ie -eq 1 -and $null -ne $edge -and $edge -eq 0 -and $null -ne $cache -and $cache -eq 0) {
        $finalResult = 'VULNERABLE'
        $status = '취약'
        $summary = 'IE에서 종료 시 임시 인터넷 파일을 보존하도록 설정했고, Edge의 종료 시 삭제 정책 두 개도 모두 꺼져 있습니다.'
    } elseif ($null -ne $ie -and !$settings.Count) {
        $regOutput = '- 종료 시 삭제 설정: 없음'
    }
} catch {
    $regOutput += '- 브라우저 레지스트리: 확인 불가 (조회 실패 또는 설정값 오류)'
}

# 2. 결과 저장
$purpose = '브라우저 사용 시 생성되는 임시 인터넷 파일 삭제를 통하여 웹 양식에 입력한 정보(예: 이름 및 주소), 자동 로그인을 위한 웹 사이트 비밀번호 정보 등을 삭제하여 개인 정보의 보안을 향상하기 위함'
$threat = '임시 인터넷 파일 폴더 내용을 삭제하지 않을 경우, 다른 계정에 저장된 임시 인터넷 파일 폴더를 통해 이메일 주소, 웹 사이트 접근 기록 등의 개인 정보를 획득할 수 있는 위험이 존재함'
$criteria_good = '"브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기''설정이''사용''으로 설정된 경우'
$criteria_bad = '"브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기''설정이''미사용''으로 설정된 경우'
$remediation = '하나의 OS만 설치하여 운영함'
$summary += ' 운영 안내(PC-09 판단기준·조치 사례): 사용 중인 브라우저에서 종료 시 캐시 삭제를 설정하고, 종료 후 다시 열어 실제 삭제 여부를 확인하세요. 가이드 조치방법란에는 PC-08과 같은 OS 설치 문구가 기재돼 있습니다.'

try {
    . (Join-Path $PSScriptRoot "lib/report-notes.ps1")
    $regOutput += Get-CiipRegistryNote 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\CACHE' Persistent 'HKCU Internet Settings\CACHE'
    $regOutput += Get-CiipRegistryNote 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\5.0\Cache' Persistent 'HKCU Internet Settings\5.0\Cache'
    try {
        $ciipPolicy = Invoke-CiipCommand { Get-ItemProperty -LiteralPath $gpPath -ErrorAction Stop } -Display "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $gpPath) -ErrorAction Stop"
        $ciipValues = @($ciipPolicy.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "$($_.Name)=$($_.Value -join ' ')" })
        $regOutput += "`n- 참고 IE 컴퓨터 정책 값: $(if ($ciipValues.Count) { $ciipValues -join ', ' } else { '없음' })"
    } catch [System.Management.Automation.ItemNotFoundException] { $regOutput += "`n- 참고 IE 컴퓨터 정책 값: 키 없음" }
    catch { $regOutput += "`n- 참고 IE 컴퓨터 정책 값: 확인 불가" }
} catch { $regOutput += "`n- 참고 HKCU CACHE Persistent: 확인 불가" }

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $regOutput `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
