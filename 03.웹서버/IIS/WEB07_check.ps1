# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-07
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 경로 내 불필요한 파일 제거
# @Description : 웹 디렉터리에서 백업 파일(.bak), 샘플 파일, 테스트 파일 등 불필요한 파일을 제거하여 정보 노출 및 공격 면적을 감소시킵니다. 이러한 파일들은 소스 코드 유출, 시스템 정보 노출, 공격자의 공격 경로 제공 등의 보안 위협이 될 수 있습니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-07"
$ITEM_NAME = "웹 서비스 경로 내 불필요한 파일 제거"
$SEVERITY = "중"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Test-IisOrdinaryPath([IO.FileSystemInfo]$Item) {
    while ($Item) {
        if ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $false }
        if ($Item -is [IO.FileInfo]) { $Item = $Item.Directory } else { $Item = $Item.Parent }
    }
    return $true
}

# Compare stock content against IIS files in the Windows component store.
function Get-IisWelcomeHash([string]$WindowsDirectory) {
    if (-not $WindowsDirectory) { return }
    $storePath = Join-Path $WindowsDirectory 'WinSxS'
    $store = Invoke-CiipCommand { Get-Item -LiteralPath $storePath -Force -ErrorAction Stop } `
        -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $storePath) -Force -ErrorAction Stop"
    if (-not (Test-IisOrdinaryPath $store)) { return }
    $filter = '*microsoft-windows-iis-startserver_31bf3856ad364e35_*'
    foreach ($component in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $store.FullName -Directory -Filter $filter -ErrorAction Stop } `
        -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $store.FullName) -Directory -Filter $(ConvertTo-CiipArgument $filter) -ErrorAction Stop")) {
        if ($component.Name -notmatch '^(amd64|x86|arm64)_microsoft-windows-iis-startserver_31bf3856ad364e35_' -or
            ($component.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        foreach ($page in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $component.FullName -File -Filter 'iisstart.htm' -Force -ErrorAction Stop } `
            -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $component.FullName) -File -Filter 'iisstart.htm' -Force -ErrorAction Stop")) {
            if (-not ($page.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $page.Length -gt 0 -and $page.Length -le 1MB) {
                (Invoke-CiipCommand { Get-FileHash -LiteralPath $page.FullName -Algorithm SHA256 -ErrorAction Stop } `
                    -Display "Get-FileHash -LiteralPath $(ConvertTo-CiipArgument $page.FullName) -Algorithm SHA256 -ErrorAction Stop").Hash
            }
        }
    }
}

$commandExecuted = '실행 없음: IIS 시스템 디렉터리 확인 불가'
$roots = @{}
$entries = 0
$candidates = 0
$confirmed = 0
$gaps = 0
$details = [Collections.Generic.List[string]]::new()
function Add-IisFileEvidence([string]$Text) {
    $details.Add("- $Text")
}
$manager = $null
try {
    $assembly = Join-Path ([Environment]::SystemDirectory) 'inetsrv/Microsoft.Web.Administration.dll'
    Invoke-CiipCommand { Add-Type -Path $assembly -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly) -ErrorAction Stop"
    try {
        $manager = New-Object Microsoft.Web.Administration.ServerManager
    } catch {
        Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_
        throw
    }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    $sites = Read-CiipIisSites $manager
    foreach ($site in $sites) {
        $apps = $site.Applications
        Add-CiipCommandResult -Display '$site.Applications' -Value $apps -Fields Path
        if (-not $apps.Count) { $gaps++; Add-IisFileEvidence '사이트의 애플리케이션: 조회 불가' }
        foreach ($app in $apps) {
            $dirs = $app.VirtualDirectories
            Add-CiipCommandResult -Display '$app.VirtualDirectories' -Value $dirs -Fields PhysicalPath
            if (-not $dirs.Count) { $gaps++; Add-IisFileEvidence '애플리케이션의 실제 경로: 조회 불가' }
            foreach ($vdir in $dirs) {
                $path = [Environment]::ExpandEnvironmentVariables([string]$vdir.PhysicalPath)
                if (-not $path -or $path -match '^[/\\]{2}|%[^%]+%' -or -not [IO.Path]::IsPathRooted($path) -or
                    ($env:OS -eq 'Windows_NT' -and $path -notmatch '^[A-Za-z]:[\\/]')) {
                    $gaps++; Add-IisFileEvidence "로컬 물리 경로: 확인 불가 (경로 누락 또는 형식 오류)"; continue
                }
                if ($env:OS -eq 'Windows_NT') {
                    try { $driveType = Invoke-CiipCommand { [IO.DriveInfo]::new($path.Substring(0,3)).DriveType } `
                        -Display "[IO.DriveInfo]::new($(ConvertTo-CiipArgument $path.Substring(0,3))).DriveType" }
                    catch { $driveType = 'Unknown' }
                    if ($driveType -ne 'Fixed') {
                        $gaps++; Add-IisFileEvidence "로컬 고정 드라이브를 확인할 수 없음 ($driveType): $path"; continue
                    }
                }
                $roots[$path] = $true
            }
        }
    }
} catch { $gaps++; Add-IisFileEvidence "IIS 구성 조회 실패: $($_.Exception.GetType().Name)" }
finally { if ($manager) { $manager.Dispose() } }

$stockHashes = $null
$visited = @{}
$readDirectories = 0
$pending = [Collections.Generic.Stack[string]]::new()
foreach ($path in $roots.Keys) {
    try {
        $root = Invoke-CiipCommand { Get-Item -LiteralPath $path -Force -ErrorAction Stop } `
            -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -Force -ErrorAction Stop"
        if (-not $root.PSIsContainer -or -not (Test-IisOrdinaryPath $root)) { throw '디렉터리 또는 연결 경로 확인 필요' }
        $pending.Push($root.FullName)
        if ($root.Name -match '^(iissamples|iishelp|iisadmpwd|sample|samples)$') {
            $candidates++; Add-IisFileEvidence "매핑된 샘플 경로 후보: $($root.FullName)"
        }
    } catch { $gaps++; Add-IisFileEvidence "경로 조회 불가: $path" }
}
while ($pending.Count) {
    $path = $pending.Pop()
    if (Test-CiipTemporaryPath $path) { continue }
    if ($visited.ContainsKey($path)) { continue }
    $visited[$path] = $true
    try {
        foreach ($entry in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop } `
            -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $path) -Force -ErrorAction Stop")) {
            if (Test-CiipTemporaryPath $entry.FullName) { continue }
            $entries++
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $gaps++; Add-IisFileEvidence "연결 대상 확인 필요: $($entry.FullName)"; continue
            }
            if ($entry.PSIsContainer) {
                $pending.Push($entry.FullName)
                if ($entry.Name -notmatch '^(iissamples|iishelp|iisadmpwd|sample|samples|examples|manual|test)$') { continue }
            } elseif ($entry.Name -eq 'iisstart.htm') {
                if ($null -eq $stockHashes) {
                    try {
                        $windowsDirectory = Invoke-CiipCommand { [Environment]::GetFolderPath('Windows') }
                        $stockHashes = @(Get-IisWelcomeHash $windowsDirectory)
                    }
                    catch { $stockHashes = @(); Add-IisFileEvidence 'Windows 구성요소 시작 페이지: 대조 불가' }
                }
                if ($stockHashes.Count -and $entry.Length -gt 0 -and $entry.Length -le 1MB -and
                    (Invoke-CiipCommand { Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256 -ErrorAction Stop } `
                        -Display "Get-FileHash -LiteralPath $(ConvertTo-CiipArgument $entry.FullName) -Algorithm SHA256 -ErrorAction Stop").Hash -in $stockHashes) {
                    $confirmed++; Add-IisFileEvidence "IIS 기본 시작 페이지 SHA-256 일치: $($entry.FullName)"; continue
                }
            } elseif ($entry.Name -notmatch '\.(bak|backup|old|temp|tmp)$|~$|^(test|sample|example)\.') { continue }
            $candidates++; Add-IisFileEvidence "업무 용도 확인 후보: $($entry.FullName)"
        }
        $readDirectories++
    } catch { $gaps++; Add-IisFileEvidence "디렉터리 또는 파일 조회 불가: $path" }
}
# The stock sample folders count even when no site maps them.
$samples = @(
    if ($env:SystemDrive) { "$($env:SystemDrive)\inetpub\iissamples" }
    if ($env:SystemRoot) { "$($env:SystemRoot)\help\iishelp"; "$($env:SystemRoot)\System32\inetsrv\IISADMPWD" }
    if ($env:CommonProgramFiles) { "$($env:CommonProgramFiles)\System\msadc\sample" }
)
foreach ($sample in $samples) {
    try {
        $null = Invoke-CiipCommand { Get-Item -LiteralPath $sample -Force -ErrorAction Stop } `
            -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $sample) -Force -ErrorAction Stop"
        if (-not $visited.ContainsKey($sample)) { $candidates++; Add-IisFileEvidence "IIS 샘플 폴더 존재: $sample" }
    } catch [System.Management.Automation.ItemNotFoundException] {
    } catch { $gaps++; Add-IisFileEvidence "IIS 샘플 폴더 존재 확인 불가: $sample" }
}
function Format-IisCount($Count) {
    if (!$Count -and $gaps) { return '확인 불가 (구성 또는 경로 조회 미완료)' }
    return "${Count}개"
}
$commandOutput = (@(
    "- 매핑된 물리 경로: $(Format-IisCount $roots.Count)"
    "- 열람한 디렉터리: $(Format-IisCount $readDirectories)"
    "- 항목: $(Format-IisCount $entries)"
    "- 기본 페이지: $(Format-IisCount $confirmed)"
    "- 후보: $(Format-IisCount $candidates)"
    "- 미확인: ${gaps}개"
) + $details.ToArray()) -join "`n"
if ($confirmed) {
    $finalResult = 'VULNERABLE'; $status = '취약'
    $summary = '서비스 경로에서 Windows IIS 구성요소와 바이트가 동일한 기본 시작 페이지를 확인했습니다. 해당 배포 파일을 제거하거나 서비스용 페이지로 교체하세요.'
} elseif ($roots.Count -and -not $gaps -and -not $entries -and -not $candidates) {
    $finalResult = 'GOOD'; $status = '양호'
    $summary = '매핑된 모든 디렉터리를 열람했으며 비어 있었습니다.'
} else {
    $finalResult = 'MANUAL'; $status = '수동진단'
    $summary = 'IIS 사이트·애플리케이션·가상 디렉터리의 실제 배포 목록을 대조하세요. iissamples, iishelp, MSADC의 Sample, IISADMPWD 및 백업·테스트 파일은 업무 용도를 확인한 뒤 불필요한 항목을 제거하세요.'
}

# 2. lib를 통한 결과 저장
$purpose = '웹 서비스 설치 시 기본으로 생성되는 샘플, 매뉴얼 파일 등 서비스에 불필요한 파일을 제거하여 불필요한 공격 대상으로 이용되는 것을 방지하기 위함'
$threat = '웹 서비스 설치 시 기본으로 생성되는 파일 및 디렉터리나 백 업, 테스트 파일 등을 제거하지 않은 경우, 비인가자에게 시스템 관련 정보 및 웹 서버 정보가 노출되거나 해킹에 악용될 수 있음'
$criteria_good = '기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하지 않을 경우'
$criteria_bad = '기본으로 생성되는 불필요한 파일 및 디렉터리가 존재하는 경우'
$remediation = '불필요한 파일 및 디렉터리를 제거하도록 설정'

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
