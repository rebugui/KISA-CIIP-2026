# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-23
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-14
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 웹 서비스 경로 내 파일의 접근 통제
# @Description : IIS 사이트 물리 경로의 파일·디렉터리 ACL을 확인하고 불필요한 일반 사용자 접근 권한을 검토합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 플랫폼 공통 보고 모듈 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-14"
$ITEM_NAME = "웹 서비스 경로 내 파일의 접근 통제"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

# ACL과 SID를 조회한 순서대로 보관하고 사이트별 시간 측정이 끝난 뒤 기록한다.
function Write-IisAclLog($Records) {
    while ($Records.Count) {
        $entry = $Records.Dequeue()
        switch ($entry[0]) {
            'acl' {
                Add-CiipCommandResult -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $entry[1]) -ErrorAction Stop" -Value $entry[2] -Errors $entry[3]
            }
            'sid' {
                Add-CiipCommandResult -Display '$ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value' -Value $entry[1] -Errors $entry[2]
            }
            'children' {
                Add-CiipCommandResult -Display '$node.EnumerateFileSystemInfos()' -Value $entry[1] -Fields FullName,Name,Attributes -Errors $entry[2]
            }
        }
    }
}

function Get-BroadWriteResult([string]$path, $Records) {
    try {
        $allow = $false
        $deny = $false
        $inheritOnly = $false
        $writeMask = [int64](
            [Security.AccessControl.FileSystemRights]::WriteData -bor
            [Security.AccessControl.FileSystemRights]::AppendData -bor
            [Security.AccessControl.FileSystemRights]::Delete -bor
            [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
            [Security.AccessControl.FileSystemRights]::ChangePermissions -bor
            [Security.AccessControl.FileSystemRights]::TakeOwnership -bor
            [Security.AccessControl.FileSystemRights]::WriteAttributes -bor
            [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes)
        try { $acl = Get-Acl -LiteralPath $path -ErrorAction Stop }
        catch { $Records.Enqueue(@('acl', $path, $null, $_)); throw }
        $Records.Enqueue(@('acl', $path, $acl, $null))
        foreach ($ace in $acl.Access) {
            try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value }
            catch {
                $Records.Enqueue(@('sid', $null, $_))
                return 'MANUAL: ACL 주체 SID 확인 실패'
            }
            $Records.Enqueue(@('sid', $sid, $null))
            if ($sid -notin 'S-1-1-0','S-1-5-11','S-1-5-32-545') { continue }
            if (([int64]$ace.FileSystemRights -band $writeMask) -eq 0) { continue }
            if (([int]$ace.PropagationFlags -band [int][Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {
                # 이 개체에는 적용되지 않는다. 상속받은 하위 개체는 각자의 ACL에서 판정한다.
                if ($ace.AccessControlType -eq 'Allow') { $inheritOnly = $true }
                continue
            }
            if ($ace.AccessControlType -eq 'Deny') { $deny = $true }
            elseif ($ace.AccessControlType -eq 'Allow') { $allow = $true }
        }
        if ($deny) { return 'MANUAL: 일반 사용자 허용·거부 ACL의 실효 권한 확인 필요' }
        if ($allow) { return 'VULNERABLE: Everyone·Authenticated Users·Users 쓰기/삭제 권한 확인' }
        if ($inheritOnly) { return 'MANUAL: 하위 전용 상속 쓰기 ACL의 적용 대상 확인 필요' }
        return ''
    } catch { return "MANUAL: ACL 조회 실패 ($($_.Exception.GetType().Name))" }
}

# 개체 하나의 ACL을 확인한다. 하위를 열람할 디렉터리이면 $true를 반환한다.
function Test-IisNodeAcl([IO.FileSystemInfo]$Node, [string]$Name, $Records) {
    $script:visited++
    if (([int]$Node.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
        $script:unknown++; $observations.Add("MANUAL: 사이트 [$Name] 재분석 지점 $($Node.FullName)"); return $false
    }
    $result = Get-BroadWriteResult $Node.FullName $Records
    if ($result) {
        $observations.Add("$result [$Name] $($Node.FullName)")
        if ($result.StartsWith('VULNERABLE:')) { $script:vulnerable++ } else { $script:unknown++ }
    }
    if ($Node.Name -match '(?i)\.(bak|old|sql|mdb|db|ini|conf|config)$') { $script:candidate++ }
    return ($Node -is [IO.DirectoryInfo])
}

# 사이트별 애플리케이션과 가상 디렉터리의 실제 경로를 모은다. 사이트 루트는 제외한다.
function Get-IisMappedPaths {
    $mapped = @{}
    $manager = $null
    try {
        $assembly = "$env:windir\System32\inetsrv\Microsoft.Web.Administration.dll"
        Invoke-CiipCommand { Add-Type -Path $assembly } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly)" | Out-Null
        $manager = New-Object Microsoft.Web.Administration.ServerManager
        foreach ($site in (Read-CiipIisSites $manager)) {
            $mapped[[string]$site.Name] = @(
                foreach ($app in $site.Applications) {
                    $dirs = $app.VirtualDirectories
                    Add-CiipCommandResult -Display '$app.VirtualDirectories' -Value $dirs -Fields Path,PhysicalPath
                    foreach ($directory in $dirs) {
                        $url = (([string]$app.Path).TrimEnd('/') + $directory.Path).TrimEnd('/')
                        if ($url) { @{ Url = $url; Path = [string]$directory.PhysicalPath } }
                    }
                }
            )
        }
        return $mapped
    } finally { if ($manager) { $manager.Dispose() } }
}

$commandExecuted = ''
$observations = New-Object 'System.Collections.Generic.List[string]'
$vulnerable = 0
$unknown = 0
$visited = 0
$candidate = 0
$mappedCount = '확인 불가'
$mapped = @{}
$seen = @{}
$starts = [Collections.Generic.List[object]]::new()
try {
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,PhysicalPath)
    if (!$sites.Count) { $unknown++; $observations.Add('MANUAL: IIS 사이트 없음') }
    if ($sites.Count) {
        try {
            $mapped = Get-IisMappedPaths
            $total = 0
            foreach ($paths in $mapped.Values) { $total += @($paths).Count }
            $mappedCount = "${total}개"
        } catch {
            $unknown++; $observations.Add("MANUAL: 애플리케이션·가상 디렉터리의 실제 경로 조회 실패 ($($_.Exception.GetType().Name))")
        }
    }
    # 매핑된 경로 자체의 ACL을 모두 확인한 뒤 하위를 열람한다. 검색 제한 때문에 뒤쪽 경로가 빠지지 않게 한다.
    foreach ($site in $sites) {
        $name = [string]$site.Name
        $records = [Collections.Generic.Queue[object]]::new()
        foreach ($entry in @(@{ Url = ''; Path = [string]$site.PhysicalPath }) + @($mapped[$name])) {
            if (!$entry) { continue }
            $label = "사이트 [$name]$(if ($entry.Url) { ' ' + $entry.Url })"
            $path = [Environment]::ExpandEnvironmentVariables($entry.Path)
            if (!$name -or !$path -or ![IO.Path]::IsPathRooted($path) -or $path -match '^[/\\]{2}|%[^%]+%') {
                $unknown++; $observations.Add("MANUAL: $label 물리 경로 확인 필요"); continue
            }
            try {
                $root = Invoke-CiipCommand { Get-Item -LiteralPath $path -ErrorAction Stop } `
                    -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
                if ($root -isnot [IO.DirectoryInfo]) { throw '사이트 물리 경로가 디렉터리가 아님' }
                $key = $root.FullName.TrimEnd('\', '/')
                if ($seen.ContainsKey($key) -or (Test-CiipTemporaryPath $root.FullName)) { continue }
                $seen[$key] = $true
                if (Test-IisNodeAcl $root $name $records) { $starts.Add(@{ Name = $name; Node = $root }) }
            } catch { $unknown++; $observations.Add("MANUAL: $label 물리 경로 조회 실패 ($($_.Exception.GetType().Name))") }
        }
        Write-IisAclLog $records
    }
    foreach ($start in $starts) {
        $name = $start.Name
        $records = [Collections.Generic.Queue[object]]::new()
        try {
            $pending = New-Object 'System.Collections.Generic.Stack[System.IO.FileSystemInfo]'
            $pending.Push($start.Node)
            while ($pending.Count) {
                $node = $pending.Pop()
                if ($node -ne $start.Node) {
                    if (Test-CiipTemporaryPath $node.FullName) { continue }
                    # 다른 매핑으로 이미 확인한 경로는 다시 세지 않는다.
                    if ($seen.ContainsKey($node.FullName)) { continue }
                    if ($visited -ge 5000) {
                        $unknown++; $observations.Add("MANUAL: 사이트 [$name] $($start.Node.FullName) 하위 ACL 검색 범위 5000개 초과"); break
                    }
                    if (!(Test-IisNodeAcl $node $name $records)) { continue }
                    $seen[$node.FullName] = $true
                }
                $children = [Collections.Generic.List[object]]::new()
                $enumerationError = $null
                try {
                    foreach ($child in $node.EnumerateFileSystemInfos()) {
                        if (!(Test-CiipTemporaryPath $child.FullName)) { $pending.Push($child) }
                        $children.Add($child)
                    }
                } catch {
                    $enumerationError = $_
                    $unknown++; $observations.Add("MANUAL: 사이트 [$name] 하위 경로 열거 실패 ($($_.Exception.GetType().Name))")
                } finally {
                    $records.Enqueue(@('children', $children, $enumerationError))
                }
            }
        } finally { Write-IisAclLog $records }
    }
} catch { $unknown++; $observations.Add("MANUAL: IIS 사이트 조회 실패 ($($_.Exception.GetType().Name))") }

finally { Stop-CiipWorkspace }
$commandOutput = @(
    "- ACL 확인 객체: ${visited}개"
    "- 파일명 검토 후보: ${candidate}개"
    "- 광범위 쓰기: $(if ($visited -or !$unknown) { "${vulnerable}개" } else { '확인 불가' })$(if ($visited -and $unknown -and !$vulnerable) { ' (확인하지 못한 경로 제외)' })"
    "- 추가 확인: ${unknown}개"
    "- 애플리케이션·가상 디렉터리 경로: $mappedCount"
    foreach ($siteName in $mapped.Keys) { foreach ($entry in $mapped[$siteName]) { "- [$siteName] $($entry.Url): $($entry.Path)" } }
    "- 검색 제한: 최대 5000개"
    foreach ($observation in $observations) {
        $observation -replace '^MANUAL:', '- 추가 확인:' -replace '^VULNERABLE:', '- 광범위 쓰기:'
    }
) -join "`n"
if ($vulnerable) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '웹 서비스 경로에서 일반 사용자 그룹의 쓰기·삭제 권한을 확인했습니다.'
} else {
    $finalResult = 'MANUAL'
    $status = '수동진단'
    $summary = '사이트·애플리케이션·가상 디렉터리의 주요 파일과 승인 사용자 범위를 대조하세요. 파일명만으로 접근 통제 적합성을 확정하지 않습니다.'
}

# 가이드라인 변수
$purpose = '웹 서비스 경로의 파일들에 관리자를 제외한 일반 사용자의 파일 접근 권한을 제거함으로써 인가되지 않은 사용자가 허용되지 않는 파일에 접근하는 것을 차단하기 위함'
$threat = '웹 서비스 경로 파일에 비인가자가 접근 가능한 경우, 해당 파일의 수정 및 삭제로 인해 웹 서비스 운영 장애 및 계정 비밀번호 정보 등의 중요한 정보가 노출될 위험이 존재함'
$criteria_good = '주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여되지 않은 경우'
$criteria_bad = '주요 설정 파일 및 디렉터리에 불필요한 접근 권한이 부여된 경우'
$remediation = '주요 설정 파일 및 디렉터리에 불필요한 접근 권한 제거 설정'

# 결과 저장
try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $sites $null
} catch { $commandOutput += "`n- 참고 IIS 정보: 확인 불가" }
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
