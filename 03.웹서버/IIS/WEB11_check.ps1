# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-11
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹 서비스 경로 설정
# @Description : IIS 사이트·앱·가상 디렉터리의 물리 경로를 확인해 기본 웹 루트 사용과 추가 분리 검토 대상을 구분합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# 플랫폼 공통 보고 모듈 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-11"
$ITEM_NAME = "웹 서비스 경로 설정"
$SEVERITY = "중"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

$commandExecuted = '실행 없음: 시스템 드라이브 또는 IIS 시스템 디렉터리 확인 불가'
$evidence = New-Object 'System.Collections.Generic.List[string]'
$finalResult = 'MANUAL'
$status = '수동진단'
$summary = '웹 서비스 경로가 다른 업무와 분리됐는지, 불필요한 경로가 없는지 담당자와 대조하세요.'
$manager = $null
$defaultRoot = ''
try {
    if (!$env:SystemDrive) { throw '시스템 드라이브 확인 실패' }
    $defaultRoot = [IO.Path]::GetFullPath((Join-Path $env:SystemDrive 'inetpub\wwwroot')).TrimEnd('\')
    $evidence.Add("- 기본 웹 루트: $defaultRoot")
    $assembly = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
    Invoke-CiipCommand { Add-Type -Path $assembly -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly) -ErrorAction Stop"
    try {
        $manager = New-Object Microsoft.Web.Administration.ServerManager
    } catch {
        Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Errors $_
        throw
    }
    Add-CiipCommandResult -Display 'New-Object Microsoft.Web.Administration.ServerManager' -Value (Format-CiipValue $manager)
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name)
    if (!$sites.Count) { $evidence.Add('- IIS 사이트: 없음 또는 조회 범위 확인 불가') }
    foreach ($site in $sites) {
        $name = [string]$site.Name
        $query = "`$manager.Sites[$(ConvertTo-CiipArgument $name)]"
        try {
            $configured = $manager.Sites[$name]
        } catch {
            Add-CiipCommandResult -Display $query -Errors $_
            throw
        }
        Add-CiipCommandResult -Display $query -Value $configured -Fields Name,Bindings -Nested @{Bindings='Protocol','BindingInformation'}
        if (!$name -or $null -eq $configured) {
            $evidence.Add("- 사이트 [$name] 구성: 조회 실패"); continue
        }
        $apps = $configured.Applications
        Add-CiipCommandResult -Display '$configured.Applications' -Value $apps -Fields Path
        foreach ($app in $apps) {
            $directories = $app.VirtualDirectories
            Add-CiipCommandResult -Display '$app.VirtualDirectories' -Value $directories -Fields Path,PhysicalPath
            foreach ($directory in $directories) {
                $raw = [string]$directory.PhysicalPath
                $label = "Site=[$name] App=[$($app.Path)] Virtual=[$($directory.Path)]"
                try {
                    $expanded = [Environment]::ExpandEnvironmentVariables($raw)
                    if (!$expanded -or $expanded -match '%[^%]+%' -or ![IO.Path]::IsPathRooted($expanded)) {
                        throw '물리 경로 확인 필요'
                    }
                    $normalized = [IO.Path]::GetFullPath($expanded).TrimEnd('\')
                    $item = Invoke-CiipCommand { Get-Item -LiteralPath $normalized -ErrorAction Stop } `
                        -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $normalized) -ErrorAction Stop"
                    if ($item -isnot [IO.DirectoryInfo]) { throw '물리 경로가 디렉터리가 아님' }
                    if (([int]$item.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                        $evidence.Add("- $label 물리 경로: $normalized (재분석 지점으로 실제 대상 확인 필요)")
                        continue
                    }
                    $evidence.Add("- $label 물리 경로: $normalized")
                    if ([string]::Equals($normalized, $defaultRoot, [StringComparison]::OrdinalIgnoreCase) -or
                        $normalized.StartsWith($defaultRoot + '\', [StringComparison]::OrdinalIgnoreCase)) {
                        $finalResult = 'VULNERABLE'
                        $status = '취약'
                        $summary = 'IIS 기본 웹 루트 또는 그 하위 경로를 사용하는 서비스가 있습니다.'
                        $evidence.Add("- $label 기본 웹 루트: 사용")
                    }
                } catch { $evidence.Add("- $label 물리 경로: $raw 조회 실패 ($($_.Exception.GetType().Name))") }
            }
        }
    }
} catch { $evidence.Add("- IIS 경로: 조회 실패 ($($_.Exception.GetType().Name))") }
finally { if ($manager) { $manager.Dispose() } }
$commandOutput = $evidence -join "`n"

# 가이드라인 변수
$purpose = '웹 서비스 영역 내 불필요한 경로를 분리해 웹 서비스의 침해가 시스템 영역으로 확장될 가능성을 최소화하기 위함'
$threat = '웹 서비스 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나, 불필요한 경로가 존재할 경우 외부에서 시스템 중요 파일이나 기능에 비인가 접근이 발생할 위험이 존재함'
$criteria_good = '웹 서버 경로를 기타 업무와 영역이 분리된 경로로 설정 및 불필요한 경로가 존재하지 않는 경우'
$criteria_bad = '웹 서버 경로를 기타 업무와 영역이 분리되지 않은 경로로 설정하거나 불필요한 경로가 있는 경우'
$remediation = '웹 서버의 경로를 별도의 경로로 변경 및 불필요한 경로 제거 설정'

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
