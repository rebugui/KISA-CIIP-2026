# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : W-22
# @Category    : Windows Server
# @Platform    : Windows Server 2008, 2012, 2016, 2019, 2022
# @Severity    : 상
# @Title       : FTP 디렉토리 접근 권한 설정
# @Description : FTP 디렉토리의 쓰기 권한 제거로 무단 파일 업로드 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================
$ErrorActionPreference = 'Stop'

# 결과 저장 및 출력
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



# Parameters
$ITEM_ID = "W-22"
$ITEM_NAME = "FTP 디렉토리 접근 권한 설정"
$SEVERITY = "상"
$CATEGORY = "2.서비스관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# Microsoft FTP 이외의 FTP 서버는 이 항목의 설정 조회 범위 밖이므로 양호를 확정하지 않는다.
function Get-OtherFtpEvidence {
    param([switch]$NoSites, [switch]$RequireAbsent)
    try {
        $all = @(Invoke-CiipCommand { Get-Service -ErrorAction Stop })
        if ($NoSites) {
            if (!$all.Count) { return '서비스 목록 확인 불가' }
            foreach ($entry in $all) {
                if ($entry.Name -in 'FTPSVC','MSFTPSVC' -and ($RequireAbsent -or $entry.Status -ne 'Stopped')) {
                    return "$($entry.Name) $($entry.Status)"
                }
            }
        }
        $running = @($all | Where-Object { $_.Status -eq 'Running' })
        $found = @($running | Where-Object {
            ($_.Name -match 'ftp|filezilla' -or $_.DisplayName -match 'ftp|filezilla') -and
            $_.Name -notmatch '^(FTPSVC|MSFTPSVC)$' -and "$($_.Name) $($_.DisplayName)" -notmatch 'tftp|sftp'
        } | ForEach-Object { "서비스 $($_.Name)" })
        if (-not @($running | Where-Object { $_.Name -match '^(FTPSVC|MSFTPSVC)$' }).Count) {
            try {
                $network = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
            } catch {
                Add-CiipCommandResult -Display '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()' -Errors $_
                throw
            }
            Add-CiipCommandResult -Display '[System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()' -Value (Format-CiipValue $network)
            if (@(Invoke-CiipCommand { $network.GetActiveTcpListeners() } | Where-Object { $_.Port -eq 21 }).Count) { $found += 'TCP 21 수신' }
        }
        return $found
    } catch {
        return "타사 FTP 실행 여부 조회 실패 ($($_.Exception.GetType().Name))"
    }
}

# 1. Check ACLs on configured IIS FTP roots
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "IIS FTP 홈 디렉터리의 설정과 접근 권한을 확인할 수 없습니다."
$commandExecuted = '실행 없음: FTP 사이트 조회 전 중단'
$commandOutput = ""
$noSites = $false
$moduleMissing = $false

try {
    try {
        Import-Module WebAdministration -ErrorAction Stop
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Value $null
    } catch {
        $moduleMissing = $_.FullyQualifiedErrorId -like 'Modules_ModuleNotFound*' -or $_.Exception -is [IO.FileNotFoundException]
        Add-CiipCommandResult -Display 'Import-Module WebAdministration -ErrorAction Stop' -Errors $_
        throw
    }
    $sites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,PhysicalPath,Bindings `
        -Nested @{ Bindings = @{ Collection = 'Protocol' } })
    $unknownBindings = @($sites | Where-Object {
        $null -eq $_.Bindings.Collection -or @($_.Bindings.Collection | Where-Object { !$_.Protocol }).Count
    })
    $ftpSites = @($sites | Where-Object {
        $_.Bindings.Collection.Protocol -contains 'ftp'
    })
    $noSites = !$ftpSites.Count -and !$unknownBindings.Count
    $aclFacts = @()
    $checked = 0
    $unreadable = 0
    $everyoneAllowed = 0
    $aclReview = 0
    foreach ($site in $ftpSites) {
        $ftpRoot = [Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath)
        $scopeLabel = "- 사이트 $(if ($site.Name) { $site.Name } else { '확인 불가' }) 홈 $(if ($ftpRoot) { $ftpRoot } else { '확인 불가' })"
        if ($ftpRoot -notmatch '^[A-Za-z]:\\' -or $ftpRoot.Contains('%')) {
            $aclFacts += "$scopeLabel ACL: 경로 확인 불가"
            $unreadable++
            continue
        }

        try {
            $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $ftpRoot -ErrorAction Stop } `
                -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $ftpRoot) -ErrorAction Stop"
            $rules = Invoke-CiipCommand { $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) } `
                -Nested @{ IdentityReference = 'Value' }
            $checked++
            $everyone = @($rules | Where-Object { $_.IdentityReference.Value -eq 'S-1-1-0' })
            $allows = @($everyone | Where-Object { $_.AccessControlType -eq 'Allow' })
            $denies = @($everyone | Where-Object { $_.AccessControlType -eq 'Deny' })
            $directAllows = @($allows | Where-Object {
                ([int]$_.PropagationFlags -band [int][System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0
            })
            $aclState = 'Everyone 허용 없음'
            if ($allows.Count -gt 0 -and $denies.Count -gt 0) {
                # The same Everyone SID has conflicting ACEs; inspect effective rights.
                $aclReview++
                $aclState = 'Everyone 적용 범위 확인 필요'
            } elseif ($directAllows.Count -gt 0) {
                $everyoneAllowed++
                $aclState = 'Everyone 허용'
            } elseif ($allows.Count -gt 0) {
                # InheritOnly can affect FTP children even though it does not apply to this root.
                $aclReview++
                $aclState = 'Everyone 적용 범위 확인 필요'
            }
            $aclFacts += "$scopeLabel ACL: $aclState"
        } catch {
            $aclFacts += "$scopeLabel ACL: 조회 실패"
            $unreadable++
        }
    }

    $commandOutput = @(
        "- FTP 사이트: $($ftpSites.Count)개"
        "- ACL 확인: $($checked)개"
        "- ACL 확인 불가: $($unreadable)개"
        "- Everyone 허용: $($everyoneAllowed)개"
        "- ACL 적용 범위 확인 필요: $($aclReview)개"
    ) -join "`n"
    if ($aclFacts) { $commandOutput += "`n" + ($aclFacts -join "`n") }
    if ($everyoneAllowed -gt 0) {
        $finalResult = "VULNERABLE"
        $status = "취약"
        $summary = "FTP 홈 디렉터리 ACL에 Everyone 허용 권한이 있습니다."
    } elseif ($aclReview -gt 0) {
        $summary = "Everyone 허용·거부 혼합 또는 상속 전용 ACL의 실효 권한과 FTP 자식 디렉터리·파일 적용 범위를 확인하십시오."
    } elseif ($unknownBindings.Count) {
        $commandOutput += "`n- FTP 바인딩: 일부 확인 불가"
    } elseif ($checked -gt 0 -and $unreadable -eq 0) {
        # FTP 권한 부여 규칙의 모든 사용자/익명 허용은 담당자 확인
        $broad = @()
        $manager = $null
        try {
            $pendingQuery = $null
            $assembly = Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll'
            Invoke-CiipCommand { Add-Type -Path $assembly -ErrorAction Stop } `
                -Display "Add-Type -Path $(ConvertTo-CiipArgument $assembly) -ErrorAction Stop"
            $pendingQuery = 'New-Object -TypeName Microsoft.Web.Administration.ServerManager'
            $manager = New-Object -TypeName Microsoft.Web.Administration.ServerManager
            Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $manager)
            $pendingQuery = '$manager.GetApplicationHostConfiguration()'
            $config = $manager.GetApplicationHostConfiguration()
            Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $config)
            $pendingQuery = $null
            $names = @($ftpSites | ForEach-Object { [string]$_.Name })
            $scopes = @($names)
            $pendingQuery = '$config.GetLocationPaths()'
            $locations = $config.GetLocationPaths()
            Add-CiipCommandResult -Display $pendingQuery -Value $locations
            $pendingQuery = $null
            foreach ($path in $locations) {
                if ($path -and $path.Contains('/') -and ($path.Split('/')[0] -in $names)) { $scopes += $path }
            }
            foreach ($scope in ($scopes | Sort-Object -Unique)) {
                $pendingQuery = "`$config.GetSection('system.ftpServer/security/authorization', $(ConvertTo-CiipArgument $scope))"
                $section = $config.GetSection('system.ftpServer/security/authorization', $scope)
                Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $section)
                $pendingQuery = '$section.GetCollection()'
                $collection = $section.GetCollection()
                Add-CiipCommandResult -Display $pendingQuery -Value $collection -Fields accessType,users,roles,permissions
                $pendingQuery = $null
                foreach ($rule in $collection) {
                    if ([string]$rule['accessType'] -in @('1', 'Deny')) { continue }
                    $users = @(([string]$rule['users']).Split(',') | ForEach-Object { $_.Trim() })
                    $roles = @(([string]$rule['roles']).Split(',') | ForEach-Object { $_.Trim() })
                    if ($users -contains '*' -or $users -contains '?' -or $roles -contains 'Everyone') {
                        $broad += "$scope(users=$($rule['users']), roles=$($rule['roles']), permissions=$($rule['permissions']))"
                    }
                }
            }
        } catch {
            if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
            $broad += '권한 부여 규칙 조회 실패'
        } finally {
            if ($null -ne $manager) { $manager.Dispose() }
        }
        if ($broad.Count) {
            $commandOutput += "`n- 확인 필요한 FTP 권한 부여: $($broad -join ', ')"
            $summary = "FTP 권한 부여 규칙의 모든 사용자·익명 허용 여부를 확인하십시오."
        } else {
        $finalResult = "GOOD"
        $status = "양호"
        $summary = "확인한 IIS FTP 홈 디렉터리 ACL에 Everyone 허용 권한이 없습니다."
        }
    }
} catch {
    $commandOutput = '- IIS 사이트 구성: 확인 불가'
}

if ($moduleMissing) {
    try {
        $role = @(Invoke-CiipCommand { Get-WindowsFeature -Name Web-Ftp-Service -ErrorAction Stop } -Fields Name,Installed)
        $noSites = $role.Count -eq 1 -and $role[0].Name -eq 'Web-Ftp-Service' -and $role[0].Installed -is [bool] -and !$role[0].Installed
        $commandOutput += "`n- Web-Ftp-Service: $(if ($noSites) { '미설치' } else { '미설치 확인 불가' })"
    } catch { $commandOutput += "`n- Web-Ftp-Service: 조회 실패" }
}
if ($noSites) {
    $signals = @(Get-OtherFtpEvidence -NoSites -RequireAbsent:$moduleMissing)
    if ($signals.Count) { $commandOutput += "`n- FTP 사용 여부 확인 필요: $($signals -join ', ')" }
    else {
        $finalResult = 'GOOD'
        $status = '양호'
        $summary = 'FTP 미사용으로 확인했습니다.'
        $commandOutput += "`n- FTP 사용 여부: 미사용"
    }
} elseif ($finalResult -eq 'GOOD') {
    $otherFtp = @(Get-OtherFtpEvidence)
    if ($otherFtp.Count) {
        $finalResult = 'MANUAL'
        $status = '수동진단'
        $summary = "Microsoft FTP 외의 FTP 서버가 실행 중이거나 실행 여부를 확인하지 못했습니다. 해당 서버의 설정을 확인하세요: $($otherFtp -join ', ')"
        $commandOutput += "`n- 타사 FTP: $($otherFtp -join ', ')"
    }
}
# 2. lib를 통한 결과 저장
$purpose = "FTP 서비스 디렉터리의 접근 권한을 적절하게 설정하여 의도치 않은 정보 유출을 방지하기 위함"
$threat = "FTP 홈 디렉터리에 과도한 권한(예. Everyone Full Control)이 부여된 경우 임의의 사용자가 쓰기, 수정이 가능하여 정보 유출, 파일 위 ‧ 변조 등의 위험이 존재함"
$criteria_good = "FTP 홈 디렉터리에 Everyone 권한이 없는 경우"
$criteria_bad = "FTP 홈 디렉터리에 Everyone 권한이 있는 경우"
$remediation = "FTP 홈 디렉터리에서 Everyone 권한 삭제, 각 사용자에게 적절한 권한 부여"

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
