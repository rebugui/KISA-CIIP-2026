# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-12
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 링크 사용 금지
# @Description : 심볼릭 링크(Symbolic Links) 사용을 제한하여 디렉터리 트래버설 공격을 방지합니다. IIS는 기본적으로 심볼릭 링크를 지원하지 않지만 추가 모듈 설치 시 확인이 필요합니다.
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
$summary = "IIS 사이트 및 가상 디렉터리의 실제 경로를 확인하고, 웹 루트 아래 링크와 별칭의 접근 범위를 검토하세요."
$missingPath = $false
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
            if ($null -eq $apps) { $missingPath = $true }
            Add-CiipCommandResult -Display '$site.Applications' -Value $apps -Fields Path
            foreach ($application in $apps) {
                $dirs = $application.VirtualDirectories
                if ($null -eq $dirs) { $missingPath = $true }
                Add-CiipCommandResult -Display '$application.VirtualDirectories' -Value $dirs -Fields PhysicalPath
                foreach ($directory in $dirs) {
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
    $paths = [Collections.Generic.List[string]]::new()
    $shortcuts = 0
    $links = 0
    $unreadable = 0
    $nonLocal = 0
    foreach ($path in $PhysicalRoot) {
        if ($env:OS -eq "Windows_NT") {
            if ($path -notmatch '^[A-Za-z]:[\\/]') {
                $nonLocal++
                continue
            }
            try {
                $drive = [System.IO.DriveInfo]::new($path.Substring(0, 2))
                $driveType = $drive.DriveType
                Add-CiipCommandResult -Display "[System.IO.DriveInfo]::new($(ConvertTo-CiipArgument $path.Substring(0, 2))).DriveType" -Value $driveType
                if ($driveType -eq [System.IO.DriveType]::Network) {
                    $nonLocal++
                    continue
                }
            } catch {
                Add-CiipCommandResult -Display "[System.IO.DriveInfo]::new($(ConvertTo-CiipArgument $path.Substring(0, 2))).DriveType" -Errors $_
                $unreadable++
                continue
            }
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
                    continue
                }
                if ($directory.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    $links++
                    $paths.Add("- 재분석 지점 경로: $($directory.FullName)")
                    continue
                }
                foreach ($entry in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $directory.FullName -Force } `
                    -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $directory.FullName) -Force" -Fields FullName,Attributes,PSIsContainer,Extension)) {
                    if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                        $links++
                        $paths.Add("- 재분석 지점 경로: $($entry.FullName)")
                    } elseif ($entry.PSIsContainer) {
                        $pending.Push($entry.FullName)
                    } elseif ($entry.Extension -in ".lnk", ".url") {
                        $shortcuts++
                        $paths.Add("- 바로가기 파일 경로: $($entry.FullName)")
                    }
                }
            } catch {
                $unreadable++
            }
        }
    }
    $commandOutput = @(
        if ($missingPath) { '- 일부 경로: 확인 불가 (애플리케이션 또는 가상 디렉터리 정보 누락)' }
        "- 지정 경로: $($PhysicalRoot.Count)개"
        if (($unreadable -or $nonLocal) -and !$shortcuts) { '- 바로가기 확장자 파일: 확인 불가 (경로 검색 미완료)' }
        else { "- 바로가기 확장자 파일: ${shortcuts}개" }
        if (($unreadable -or $nonLocal) -and !$links) { '- 재분석 지점: 확인 불가 (경로 검색 미완료)' }
        else { "- 재분석 지점: ${links}개" }
        "- 조회 실패: ${unreadable}개"
        "- 별도 확인 경로: ${nonLocal}개"
        $paths
    ) -join "`n"
}

# 가이드라인 변수
$purpose = '무분별한 심볼 릭 링크, 별칭(aliases) 등을 제거하여 허용하지 않은 경로에서의 접근을 차단해 경로 검증을 우회한 시스템 파일 접근을 방지하기 위함'
$threat = '보안상 민감한 내용이 포함되어 있는 파일이 악의적인 사용자에게 노출될 경우 침해 사고로 이어질 위험이 존재함 접근을 허용한 웹 디렉터리 내에 서버의 다른 디렉터리나 파일들에 접근할 수 있는 심볼 릭 링크, aliases, 바로가기 등이 존재하는 경우 해당 링크를 통해 허용하지 않은 다른 디렉터리에 액세스할 수 있는 위험이 존재함'
$criteria_good = '심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하지 않는 경우'
$criteria_bad = '심볼 릭 링크,aliases, 바로가기 등의 링크 사용을 허용하는 경우'
$remediation = '웹 서비스 링크 사용 제한 설정'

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
