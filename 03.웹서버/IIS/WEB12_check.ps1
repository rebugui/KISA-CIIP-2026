# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-30
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-12
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 링크 사용 금지
# @Description : 심볼릭 링크(Symbolic Links) 사용을 제한하여 디렉터리 트래버설 공격을 방지합니다. 사이트와 가상 디렉터리의 실제 경로에 있는 바로가기 파일, 심볼릭 링크, 정션으로 판정합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

param([string[]]$PhysicalRoot)

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-12"
$ITEM_NAME = "웹 서비스 링크 사용 금지"
$SEVERITY = "중"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = "웹 경로 전체를 확인하지 못했습니다. IIS 사이트와 가상 디렉터리의 실제 경로 아래에 바로가기 파일, 심볼릭 링크, 정션이 있는지 확인하세요."
$missingPath = $false
$discovered = $null
$virtual = [Collections.Generic.List[string]]::new()
$paths = [Collections.Generic.List[string]]::new()
$shortcuts = 0
$links = 0
$otherReparse = 0
$parentLinks = 0
$unreadable = 0
$nonLocal = 0
$unknownFiles = [ordered]@{}
# Windows가 이전 버전 호환용으로 만들어 두는 링크다.
$systemLinks = '^[A-Za-z]:[\\/](Documents and Settings|ProgramData[\\/](Application Data|Desktop|Documents|Start Menu|Templates)|Users[\\/](All Users|Default User))$'

# 심볼릭 링크와 정션만 링크로 센다. 폴더에 탑재한 볼륨도 LinkType이 Junction이지만 다른 폴더로 가는 링크가 아니다.
# 탑재한 볼륨과 중복 제거, 클라우드 파일 같은 다른 재분석 지점은 따로 적고 수동진단한다.
# 웹 경로의 상위 폴더에 탑재한 볼륨은 그 안을 모두 검색하므로 표시만 한다.
# 상위 폴더의 링크는 웹으로 요청할 수 있는 위치가 아니지만 웹 경로가 링크를 거치므로 수동진단한다.
function Add-ReparsePoint($Item, [switch]$Parent) {
    $type = [string]$Item.LinkType
    $target = $Item.Target -join ', '
    Add-CiipCommandResult -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $Item.FullName) -Force | Select-Object LinkType,Target" -Value "LinkType: $type", "Target: $target"
    if ($type -eq 'Junction' -and $target -match '^[\\?]*Volume\{[^}]+\}\\?$') {
        if (!$Parent) { $script:otherReparse++ }
        $paths.Add("- 폴더에 탑재한 볼륨: $($Item.FullName) (대상: $target)")
    } elseif ($Parent -and $type -in 'SymbolicLink','Junction') {
        $script:parentLinks++
        $paths.Add("- 웹 경로의 상위 폴더 링크: $($Item.FullName) ($type, 대상: $(if ($target) { $target } else { '확인 불가' }))")
    } elseif ($type -in 'SymbolicLink','Junction') {
        $script:links++
        $paths.Add("- 링크 경로: $($Item.FullName) ($type, 대상: $(if ($target) { $target } else { '확인 불가' }))")
    } elseif (!$Item.PSIsContainer) {
        # 중복 제거된 파일처럼 많을 수 있는 파일은 폴더별로 모아 적는다.
        $script:otherReparse++
        $folder = [IO.Path]::GetDirectoryName($Item.FullName)
        if (!$unknownFiles.Contains($folder)) { $unknownFiles[$folder] = [Collections.Generic.List[string]]::new() }
        $unknownFiles[$folder].Add($Item.FullName)
    } else {
        $script:otherReparse++
        $paths.Add("- 종류를 확인하지 못한 재분석 지점: $($Item.FullName)")
    }
}
$commandExecuted = '실행 없음: 경로 미지정, IIS 자동 조회 환경 아님'
$commandOutput = "- 점검할 물리 경로: 확인 불가 (경로 미지정, IIS 자동 조회 환경 아님)"

if (-not $PhysicalRoot -and $env:OS -eq "Windows_NT" -and $env:windir) {
    $manager = $null
    try {
        $assembly = Join-Path $env:windir "System32\inetsrv\Microsoft.Web.Administration.dll"
        Invoke-CiipCommand { Add-Type -Path $assembly } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly)"
        try {
            $manager = New-Object Microsoft.Web.Administration.ServerManager
        } catch {
            Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_
            throw
        }
        Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
        $sites = Read-CiipIisSites $manager
        $discovered = foreach ($site in $sites) {
            $apps = $site.Applications
            if (!$apps.Count) { $missingPath = $true }
            Add-CiipCommandResult -Display '$site.Applications' -Value $apps -Fields Path
            foreach ($application in $apps) {
                $dirs = $application.VirtualDirectories
                if (!$dirs.Count) { $missingPath = $true }
                Add-CiipCommandResult -Display '$application.VirtualDirectories' -Value $dirs -Fields Path,PhysicalPath
                foreach ($directory in $dirs) {
                    if ($directory.Path -and $directory.Path -ne '/') {
                        $virtual.Add("- 가상 디렉터리(사용 여부는 WEB-17에서 판정): $($site.Name)$(([string]$application.Path).TrimEnd('/'))$($directory.Path) (실제 경로: $($directory.PhysicalPath))")
                    }
                    if ($directory.PhysicalPath) {
                        [Environment]::ExpandEnvironmentVariables($directory.PhysicalPath)
                    } else { $missingPath = $true }
                }
            }
        }
        $PhysicalRoot = @($discovered | Sort-Object -Unique)
        if ($missingPath -and !$PhysicalRoot) {
            $commandOutput = "- IIS 설정의 물리 경로: 확인 불가 (애플리케이션 또는 가상 디렉터리 정보 누락)"
        } elseif (-not $PhysicalRoot) {
            $commandOutput = "- IIS 설정의 물리 경로: 없음"
        }
    } catch {
        $commandOutput = "- IIS 사이트와 가상 디렉터리의 물리 경로: 확인 불가 (조회 실패, $($_.Exception.GetType().Name))"
    } finally {
        if ($manager) { $manager.Dispose() }
    }
}

if ($PhysicalRoot) {
    $commandExecuted = '실행 없음: 로컬 드라이브 경로 확인 불가'
    # 앱 폴더가 사이트 폴더 안에 있어도 한 번만 센다.
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $parents = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $PhysicalRoot) {
        if ($env:OS -eq "Windows_NT") {
            if ($path -notmatch '^[A-Za-z]:[\\/]') {
                $nonLocal++
                $paths.Add("- 별도 확인 경로: $path (네트워크 경로 또는 드라이브 문자로 시작하지 않는 경로)")
                continue
            }
            try {
                $drive = [System.IO.DriveInfo]::new($path.Substring(0, 2))
                $driveType = $drive.DriveType
                Add-CiipCommandResult -Display "[System.IO.DriveInfo]::new($(ConvertTo-CiipArgument $path.Substring(0, 2))).DriveType" -Value $driveType
                if ($driveType -eq [System.IO.DriveType]::Network) {
                    $nonLocal++
                    $paths.Add("- 별도 확인 경로: $path (네트워크 드라이브)")
                    continue
                }
            } catch {
                Add-CiipCommandResult -Display "[System.IO.DriveInfo]::new($(ConvertTo-CiipArgument $path.Substring(0, 2))).DriveType" -Errors $_
                $unreadable++
                $paths.Add("- 조회 실패 경로: $path")
                continue
            }
        }
        # 드라이브 자체와 Windows 기본 링크는 제외한다.
        $parent = $path.TrimEnd('\', '/') -replace '[\\/]+[^\\/]+$', ''
        while ($parent -match '[\\/][^\\/]') {
            if ($parents.Add($parent) -and $parent -notmatch $systemLinks) {
                try {
                    $directory = Invoke-CiipCommand { Get-Item -LiteralPath $parent -Force } `
                        -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $parent) -Force" -Fields FullName,Attributes,PSIsContainer
                    if (($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and
                        !$seen.Contains($directory.FullName.TrimEnd('\', '/'))) {
                        $before = $otherReparse
                        Add-ReparsePoint $directory -Parent
                        # 여기서 센 재분석 지점은 다른 경로를 검색할 때 다시 세지 않는다.
                        if ($otherReparse -gt $before) { [void]$seen.Add($directory.FullName.TrimEnd('\', '/')) }
                    }
                } catch [System.Management.Automation.ItemNotFoundException] {
                    # 없는 경로는 아래에서 조회 실패로 센다.
                } catch {
                    $unreadable++
                    $paths.Add("- 조회 실패 경로: $parent")
                }
            }
            $parent = $parent -replace '[\\/]+[^\\/]+$', ''
        }
        $pending = [System.Collections.Generic.Stack[string]]::new()
        $pending.Push($path)
        while ($pending.Count -gt 0) {
            $current = $pending.Pop()
            if (Test-CiipTemporaryPath $current) { continue }
            try {
                $directory = Invoke-CiipCommand { Get-Item -LiteralPath $current -Force } `
                    -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $current) -Force" -Fields FullName,Attributes,PSIsContainer
                if (-not $directory.PSIsContainer -or $directory.PSProvider.Name -ne "FileSystem") {
                    $unreadable++
                    $paths.Add("- 조회 실패 경로: $current")
                    continue
                }
                if (!$seen.Add($directory.FullName.TrimEnd('\', '/'))) { continue }
                if ($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    Add-ReparsePoint $directory
                    continue
                }
                foreach ($entry in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $directory.FullName -Force } `
                    -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $directory.FullName) -Force" -Fields FullName,Attributes,PSIsContainer,Extension)) {
                    if ($entry.PSIsContainer) {
                        $pending.Push($entry.FullName)
                    } elseif ($entry.Extension -in ".lnk", ".url") {
                        $shortcuts++
                        $paths.Add("- 바로가기 파일 경로: $($entry.FullName)")
                    } elseif ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        Add-ReparsePoint $entry
                    }
                }
            } catch {
                $unreadable++
                $paths.Add("- 조회 실패 경로: $current")
            }
        }
    }
    foreach ($folder in $unknownFiles.Keys) {
        $files = $unknownFiles[$folder]
        $paths.Add("- 종류를 확인하지 못한 재분석 지점: $(if ($files.Count -eq 1) { $files[0] } else { "$folder 폴더의 파일 $($files.Count)개 (예: $([IO.Path]::GetFileName($files[0])))" })")
    }
    $commandOutput = @(
        if ($missingPath) { '- 일부 경로: 확인 불가 (애플리케이션 또는 가상 디렉터리 정보 누락)' }
        "- 지정 경로: $($PhysicalRoot.Count)개"
        if (($unreadable -or $nonLocal -or $otherReparse) -and !$shortcuts) { '- 바로가기 확장자 파일: 확인 불가 (경로 검색 미완료)' }
        else { "- 바로가기 확장자 파일: ${shortcuts}개" }
        if (($unreadable -or $nonLocal -or $otherReparse) -and !$links) { '- 심볼릭 링크와 정션: 확인 불가 (경로 검색 미완료)' }
        else { "- 심볼릭 링크와 정션: ${links}개" }
        if ($otherReparse) { "- 탑재한 볼륨 또는 종류를 확인하지 못한 재분석 지점: ${otherReparse}개" }
        if ($parentLinks) { "- 웹 경로의 상위 폴더에 있는 링크: ${parentLinks}개" }
        "- 조회 실패: ${unreadable}개"
        "- 별도 확인 경로: ${nonLocal}개"
        $paths
        $virtual
    ) -join "`n"
}
if ($shortcuts -or $links) {
    $finalResult = 'VULNERABLE'
    $status = '취약'
    $summary = '웹 경로에 바로가기 파일, 심볼릭 링크 또는 정션이 있습니다. 제거하세요. 링크로 구성한 페이지는 제거하면 동작하지 않을 수 있습니다.'
} elseif ($discovered -and !$missingPath -and !$unreadable -and !$nonLocal -and !$otherReparse -and !$parentLinks) {
    $finalResult = 'GOOD'
    $status = '양호'
    $summary = '모든 IIS 사이트와 가상 디렉터리의 실제 경로에 바로가기 파일, 심볼릭 링크, 정션이 없습니다.'
} elseif ($discovered -and !$missingPath -and !$unreadable -and !$nonLocal -and !$otherReparse) {
    $summary = '웹 경로 안에는 링크가 없지만 웹 경로의 상위 폴더가 심볼릭 링크 또는 정션입니다. 링크가 가리키는 폴더에 웹 서비스와 관계없는 파일이 있는지 확인하세요.'
} elseif ($PhysicalRoot -and !$discovered) {
    $summary = '지정한 경로에서는 링크를 찾지 못했습니다. 지정한 경로가 모든 사이트와 가상 디렉터리를 포함하는지, 읽지 못한 경로가 있는지 확인하세요.'
}

# 가이드라인 변수
$purpose = '무분별한 심볼릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함'
$threat = '보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함'
$criteria_good = '심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우'
$criteria_bad = '심볼릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우'
$remediation = '웹 서비스 링크 사용 제한 설정'

# 결과 저장
try {
    . (Join-Path $PSScriptRoot 'lib/iis-notes.ps1')
    $commandOutput += Get-IisReferenceNotes $ITEM_ID $sites $paths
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
