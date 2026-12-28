# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-13
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 설정 파일 노출 제한
# @Description : IIS 응용 프로그램의 DB 연결 파일 요청 필터와 처리기 매핑을 점검합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-13"
$ITEM_NAME = "웹 서비스 설정 파일 노출 제한"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = '실행 없음: IIS 조회 전 중단'
$evidence = New-Object 'System.Collections.Generic.List[string]'
$checked = 0
$allowedCount = @{ '.asa' = 0; '.asax' = 0 }
$unverified = 0
$timeout = 120
if ($env:CIIP_IIS_WEB13_TIMEOUT_SECONDS -match '^\d{1,9}$') {
    $timeout = [int]$env:CIIP_IIS_WEB13_TIMEOUT_SECONDS
}
$clock = [Diagnostics.Stopwatch]::StartNew()
$expired = $false
$violation = $false
$manager = $null
try {
    Add-Type -Path "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
    $manager = New-Object Microsoft.Web.Administration.ServerManager
    $commandExecuted = '(New-Object Microsoft.Web.Administration.ServerManager).Sites'
    :sites foreach ($site in $manager.Sites) {
        $roots = @{}
        $handlersSeen = @{}
        foreach ($app in $site.Applications) {
            foreach ($directory in $app.VirtualDirectories) {
                $url = ($app.Path.TrimEnd('/') + $directory.Path).TrimEnd('/') + '/'
                $roots[$url] = [Environment]::ExpandEnvironmentVariables($directory.PhysicalPath)
            }
        }
        $pending = New-Object System.Collections.Stack
        foreach ($url in $roots.Keys) {
            $pending.Push(@{ Url = $url; Physical = $roots[$url]; IsRoot = $true })
        }
        while ($pending.Count) {
            if ($timeout -gt 0 -and $clock.Elapsed.TotalSeconds -ge $timeout) {
                $expired = $true
                break sites
            }
            $current = $pending.Pop()
            $path = $current.Url.TrimEnd('/')
            if (-not $path) { $path = '/' }
            $scope = "$($site.Name)$path"
            try {
                if ($current.Physical -notmatch '^[A-Za-z]:\\') { throw '로컬 실제 경로 확인 필요' }
                if ($current.IsRoot) {
                    $full = [IO.Path]::GetFullPath($current.Physical)
                    $drive = [IO.Path]::GetPathRoot($full)
                    if ([IO.DriveInfo]::new($drive).DriveType -notin 'Fixed','Removable','CDRom','Ram') {
                        throw '로컬 볼륨 확인 필요'
                    }
                    $prefix = $drive
                    foreach ($part in $full.Substring($drive.Length).Split('\')) {
                        if (!$part) { continue }
                        $prefix = [IO.Path]::Combine($prefix, $part)
                        $attributes = [int][IO.File]::GetAttributes($prefix)
                        if (($attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                            throw '재분석 지점 확인 필요'
                        }
                    }
                }
                if ($current.IsRoot) { $commandExecuted += "; Get-Item -LiteralPath '$($current.Physical)' (하위 디렉터리 포함 열람)" }
                $physical = Get-Item -LiteralPath $current.Physical -Force -ErrorAction Stop
                if (-not ($physical -is [IO.DirectoryInfo]) -or
                    (([int]$physical.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                    throw '실제 디렉터리 확인 필요'
                }
            } catch {
                $unverified++
                $evidence.Add("$scope 확인 필요: $_")
                continue
            }
            try {
                $policy = $null
                if ($current.IsRoot) { $commandExecuted += "; GetWebConfiguration('$($site.Name)', '$path' 및 하위) system.webServer/security/requestFiltering/fileExtensions, system.webServer/handlers" }
                $config = $manager.GetWebConfiguration($site.Name, $path)
                $filters = $config.GetSection('system.webServer/security/requestFiltering').GetChildElement('fileExtensions')
                $entries = $filters.GetCollection()
                $policy = @{}
                foreach ($ext in '.asa', '.asax') {
                    $allowed = $filters.GetAttributeValue('allowUnlisted')
                    foreach ($entry in $entries) {
                        if ($entry.GetAttributeValue('fileExtension') -eq $ext) {
                            $allowed = $entry.GetAttributeValue('allowed')
                            break
                        }
                    }
                    if ($allowed -isnot [bool]) { throw "확장자 허용 설정 확인 불가" }
                    $policy[$ext] = $allowed
                    if ($current.IsRoot -or ($allowed -and (!$current.ParentPolicy -or !$current.ParentPolicy[$ext]))) { $evidence.Add("$scope $ext allowed=$allowed") }
                    if ($allowed) { $violation = $true; $allowedCount[$ext]++ }
                }
                $checked++
                foreach ($handler in $config.GetSection('system.webServer/handlers').GetCollection()) {
                    if ($handler.GetAttributeValue('path') -in '*.asa', '*.asax') {
                        $description = "handler=$($handler.GetAttributeValue('name')) path=$($handler.GetAttributeValue('path')) type=$($handler.GetAttributeValue('type'))"
                        if (!$handlersSeen.ContainsKey($description)) {
                            $handlersSeen[$description] = $true
                            $evidence.Add("$scope $description")
                        }
                    }
                }
            } catch {
                $unverified++
                $evidence.Add("$scope 설정 확인 실패: $_")
            }
            try {
                foreach ($child in $physical.EnumerateDirectories()) {
                    if ($timeout -gt 0 -and $clock.Elapsed.TotalSeconds -ge $timeout) {
                        $expired = $true
                        break sites
                    }
                    $childUrl = $current.Url + $child.Name + '/'
                    if (-not $roots.ContainsKey($childUrl)) {
                        $pending.Push(@{ Url = $childUrl; Physical = $child.FullName; IsRoot = $false; ParentPolicy = $policy })
                    }
                }
            } catch {
                $unverified++
                $evidence.Add("$scope 하위 디렉터리 확인 필요: $_")
            }
        }
    }
} catch {
    $evidence.Add("IIS 설정 확인 실패: $_")
} finally {
    if ($null -ne $manager) { $manager.Dispose() }
}

if ($violation) {
    $finalResult = "VULNERABLE"
    $status = "취약"
    $summary = "IIS 경로의 유효 요청 필터에서 .asa 또는 .asax 확장자를 허용합니다."
} else {
    $finalResult = "MANUAL"
    $status = "수동진단"
    $summary = "하위 경로별 예외, 처리기 매핑의 필요성과 실제 DB 연결 파일에 대한 일반 사용자 접근권한을 확인하십시오."
}
if ($expired) {
    $evidence.Add("제한 시간 ${timeout}초 경과. 남은 사이트와 디렉터리는 수동 확인 필요. CIIP_IIS_WEB13_TIMEOUT_SECONDS=0으로 시간 제한 없이 다시 실행할 수 있습니다.")
}
$evidence.Insert(0, "확장자 유효 설정 확인 경로: $checked; .asa 허용: $($allowedCount['.asa']); .asax 허용: $($allowedCount['.asax']); 확인 실패: $unverified; time_limit_reached=$expired")
$commandOutput = $evidence -join "`n"

# 가이드라인 변수
$purpose = '웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하여, DB 연결 정보(사용자 이름, 비밀번호 등)가 외부에 노출되거나 공격자의 DB 접근 및 관리자 권한 획득 등의 다양한 공격을 방지하기 위함'
$threat = '웹 서비스에서 DB 연결 파일에 대한 접근 권한 제한 및 불필요한 스크립트 매핑을 제거하지 않을 경우, DB 연결 파일에 존재하는 데이터베이스 관련 정보(IP 주소, DB 명, 비밀번호), 서버 내부 IP 주소, 웹 서비스 환경 설정 정보 등 보안상 민감한 내용이 악의적인 사용자에게 노출될 위험이 존재함'
$criteria_good = '일반 사용자의 DB 연결 파일에 대한 접근을 제한하고, 불필요한 스크립트 매핑이 제거된 경우'
$criteria_bad = '일반 사용자의 DB 연결 파일에 대한 접근을 제한하지 않거나, 불필요한 스크립트 매핑이 제거되지 않은 경우'
$remediation = 'DB 연결 파일에 대한 접근 권한 제한 또는 불필요한 스크립트 매핑 제거 등을 통한 웹 서비스 내 DB 연결 취약점 제거 설정'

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
