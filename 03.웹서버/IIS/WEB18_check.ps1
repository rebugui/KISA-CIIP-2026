# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-18
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 WebDAV 비활성화
# @Description : WebDAV(Web Distributed Authoring and Versioning)를 비활성화하여 파일 무단 수정, 삭제, 업로드 등 악의적인 조작을 방지합니다. WebDAV 활성화 시 인증된 사용자가 HTTP를 통해 파일을 직접 조작할 수 있어 보안 위험이 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-18"
$ITEM_NAME = "웹 서비스 WebDAV 비활성화"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = ''
$facts = [Collections.Generic.List[string]]::new()
try {
    # IIS WebDAV 설치 및 활성화 확인
    $role = Invoke-CiipCommand { Get-WindowsFeature -Name Web-DAV-Publishing -ErrorAction Stop } -Fields Name,InstallState
    if ($role.InstallState -notin @('Installed', 'Available', 'Removed')) {
        throw 'WebDAV 역할 서비스의 설치 상태를 확인할 수 없습니다.'
    }
    $webdavEnabled = $false
    $siteInfo = @()

    # WebDAV 모듈 설치 확인
    $webdavInstalled = $role.InstallState -eq 'Installed'
    $facts.Add("- WebDAV 설치 상태: $($role.InstallState)")

    if ($webdavInstalled) {
        $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name)
        $facts.Add("- 조회한 IIS 사이트: $($sites.Count)개")
        if ($sites.Count -eq 0) { throw '조회된 IIS 웹 사이트가 없습니다.' }
        $unknownSites = 0
        foreach ($site in $sites) {
            $siteName = $site.Name

            # WebDAV 설정 확인
            try {
                $setting = Invoke-CiipCommand { Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/webdav/authoring' -Name enabled -ErrorAction Stop } `
                    -Display "Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $(ConvertTo-CiipArgument $siteName) -Filter 'system.webServer/webdav/authoring' -Name enabled -ErrorAction Stop" -Fields Value
                $enabled = [bool]::Parse([string]$setting.Value)
                $facts.Add("- [$siteName] WebDAV: $(if ($enabled) { '켜짐' } else { '꺼짐' })")
            } catch {
                $facts.Add("- [$siteName] WebDAV: 확인 불가")
                $unknownSites++
                continue
            }
            if ($enabled) {
                $webdavEnabled = $true
                $siteInfo += "Site: $siteName, WebDAV: Enabled"
            }
        }
    }


    if ($webdavEnabled) {
        $finalResult = "VULNERABLE"
        $summary = "WebDAV가 활성화되어 있습니다: " + ($siteInfo -join ", ")
        $status = "취약"
    } elseif ($webdavInstalled -and $unknownSites -gt 0) {
        throw "WebDAV 설정을 확인하지 못한 사이트 수: $unknownSites"
    } elseif ($webdavInstalled) {
        $finalResult = "GOOD"
        $summary = "WebDAV가 설치되어 있지만 비활성화되어 있습니다. (보안 권고사항 준수)"
        $status = "양호"
    } else {
        $finalResult = "GOOD"
        $summary = "WebDAV가 설치되어 있지 않습니다. (보안 권고사항 준수)"
        $status = "양호"
    }

} catch {
    $finalResult = "MANUAL"
    $summary = "진단 실패: 수동 확인 필요"
    $status = "수동진단"
    $facts.Add("- WebDAV 설정: 확인 불가 ($($_.Exception.GetType().Name))")
}
$commandOutput = $facts -join "`n"

# 2. lib를 통한 결과 저장
$purpose = 'WebDAV 서비스를 비활성화하여,WebDAV에서 발견되는 다수의 인증 우회 취약점을 제거하고자함'
$threat = 'WebDAV가 활성화되어 있는 경우 웹 서비스에 악의적으로 작성된 요청을 이용하여 인증을 우회함으로써 비밀번호로 보호된 WebDAV의 자원에 접근 (디렉터리 열람, 파일 다운로드 등)이 가능하며, WebDAV에 의해 호출된 일부 구성 요소에 매개 변수를 정확하게 점검하지 않는 결함이 존재하여, 이로 인해 버퍼 오버런이 발생할 위험이 존재함'
$criteria_good = 'WebDAV 서비스를 비활성화하고 있는 경우'
$criteria_bad = 'WebDAV 서비스를 활성화하고 있는 경우'
$remediation = 'WebDAV 서비스 비활성화 설정'

try {
    $davNotes = @(Invoke-CiipCommand {
        $limits = Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/security/isapiCgiRestriction' -ErrorAction Stop
        if ($null -eq $limits.Collection) { throw '제한 목록 확인 불가' }
        foreach ($entry in $limits.Collection) {
            if ($entry.path -match '(webdav|[\\/]httpext\.dll$)' -or $entry.description -match 'WebDAV' -or $entry.groupId -match 'WebDAV') {
                [pscustomobject]@{
                    Path = if (!$entry.path) { '확인 불가' } else { $entry.path }
                    Allowed = if ($entry.allowed -is [bool]) { $entry.allowed } else { '확인 불가' }
                }
            }
        }
    } -Fields Path,Allowed)
    if (!$davNotes.Count) { $commandOutput += "`n- 참고 WebDAV ISAPI/CGI: 없음" }
    foreach ($davNote in $davNotes) {
        $permission = if ($davNote.Allowed -isnot [bool]) { '확인 불가' } elseif ($davNote.Allowed) { '허용' } else { '허용 안 함' }
        $commandOutput += "`n- 참고 WebDAV ISAPI/CGI: $($davNote.Path) ($permission)"
    }
} catch {
    $commandOutput += "`n- 참고 WebDAV ISAPI/CGI: 확인 불가"
}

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

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
