# Classify only access grants with a known trustee and a complete ordinary DACL.
function Get-LogSidVerdict($OwnerSid, [bool]$NullDacl, $Rules) {
    if ($NullDacl) { return 'VULNERABLE' }
    $trusted = @('S-1-5-18', 'S-1-5-32-544',
        'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') # TrustedInstaller
    $ordinary = @('S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546')
    $other = $false
    $complex = $false
    $deny = $false
    $unknownTrustee = $OwnerSid -notin $trusted
    foreach ($rule in $Rules) {
        if ($rule.InheritOnly -or $rule.Mask -eq 0) { continue }
        switch ($rule.Kind) {
            'AccessAllowed' {
                if ($rule.Sid -in $ordinary -or $rule.Sid -match '^S-1-5-21-\d+-\d+-\d+-(513|514)$') { $other = $true }
                elseif ($rule.Sid -notin $trusted) { $unknownTrustee = $true }
            }
            'AccessDenied' { $deny = $true }
            default { $complex = $true }
        }
    }
    if ($other -and -not $deny -and -not $complex) { return 'VULNERABLE' }
    if ($other -or $unknownTrustee -or $complex) { return 'MANUAL' }
    return 'GOOD'
}

function Get-LogAclVerdict([string]$Path) {
    $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $Path -ErrorAction Stop } `
        -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop"
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $rules = @(
        foreach ($ace in $raw.DiscretionaryAcl) {
            [PSCustomObject]@{
                Kind = [string]$ace.AceType
                Sid = $ace.SecurityIdentifier.Value
                Mask = $ace.AccessMask
                InheritOnly = (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0)
            }
        }
    )
    Get-LogSidVerdict $raw.Owner.Value ($null -eq $raw.DiscretionaryAcl) $rules
}

function Resolve-IisConfiguredLogPath([string]$Value) {
    $path = [Environment]::ExpandEnvironmentVariables($Value)
    if ($path -notmatch '^[a-zA-Z]:[\\/]' -or $path -match '%[^%]+%' -or
        $path.Substring(2).Contains(':') -or $path -match '(^|[\\/])\.\.?([\\/]|$)') {
        throw '로컬 로그 절대 경로를 확인할 수 없습니다.'
    }
    $path = [IO.Path]::GetFullPath($path).TrimEnd('\')
    $volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($path))
    if ($volume.DriveType -ne [IO.DriveType]::Fixed -or $path.Length -le 3) { throw '로컬 고정 디스크 경로 확인 필요' }
    $path
}

function Get-IisConfiguredLogScope([string]$SiteName) {
    $scope = @{Roots=@(); Parents=@(); Unknown=0; Commands=@(); QueryFailed=$false; UnknownSites=@()}
    $manager = $null
    $pendingQuery = $null
    try {
        $dll = Join-Path ([Environment]::SystemDirectory) 'inetsrv\Microsoft.Web.Administration.dll'
        Invoke-CiipCommand { Add-Type -Path $dll -ErrorAction Stop } `
            -Display "Add-Type -Path $(ConvertTo-CiipArgument $dll) -ErrorAction Stop"
        $pendingQuery = 'New-Object Microsoft.Web.Administration.ServerManager'
        $manager = New-Object Microsoft.Web.Administration.ServerManager
        Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $manager)
        $scope.Commands += '(New-Object Microsoft.Web.Administration.ServerManager).GetApplicationHostConfiguration() system.applicationHost/log'
        $pendingQuery = '$manager.GetApplicationHostConfiguration().GetSection(''system.applicationHost/log'')'
        $log = $manager.GetApplicationHostConfiguration().GetSection('system.applicationHost/log')
        Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $log)
        $pendingQuery = $null
        $mode = [string](Invoke-CiipCommand { $log.GetAttributeValue('centralLogFileMode') })
        if ($mode -in @('Site','0')) {
            $scope.Commands += '(New-Object Microsoft.Web.Administration.ServerManager).Sites (LogFile)'
            $pendingQuery = '$manager.Sites'
            $sites = $manager.Sites
            Add-CiipCommandResult -Display $pendingQuery -Value $sites -Fields Name,Id
            $pendingQuery = $null
            foreach ($site in $sites) {
                if ($SiteName -and $site.Name -ne $SiteName) { continue }
                try {
                    $settings = Invoke-CiipCommand { $site.LogFile } -Fields Enabled,LogFormat,Directory
                    if (-not $settings.Enabled -or [long]$site.Id -le 0 -or
                        [string]$settings.LogFormat -notin @('W3C','IIS','NCSA')) { throw '파일 로깅 확인 필요' }
                    if ([string]$settings.LogFormat -eq 'W3C') {
                        $target = [string](Invoke-CiipCommand { $settings.GetAttributeValue('logTargetW3C') })
                        if ($target -notmatch '(^|,\s*)File($|,)' -and $target -notin @('1','3')) { throw 'W3C 파일 대상 확인 필요' }
                    }
                    $parent = Resolve-IisConfiguredLogPath $settings.Directory
                    $scope.Parents += $parent
                    $scope.Roots += Join-Path $parent ('W3SVC' + $site.Id)
                } catch { $scope.Unknown++; $scope.UnknownSites += [string]$site.Name }
            }
        } elseif ($mode -in @('CentralW3C','CentralBinary','1','2')) {
            if ($SiteName) { throw '중앙 로깅은 서버 범위에서 점검하세요.' }
            $element = if ($mode -in @('CentralW3C','2')) { 'centralW3CLogFile' } else { 'centralBinaryLogFile' }
            $pendingQuery = '$log.GetChildElement(' + (ConvertTo-CiipArgument $element) + ')'
            $central = $log.GetChildElement($element)
            Add-CiipCommandResult -Display $pendingQuery -Value (Format-CiipValue $central)
            $pendingQuery = $null
            $centralEnabled = Invoke-CiipCommand { $central.GetAttributeValue('enabled') }
            if ($centralEnabled -ne $true) { throw '중앙 파일 기록 확인 필요' }
            $centralDirectory = Invoke-CiipCommand { $central.GetAttributeValue('directory') }
            $scope.Roots += Resolve-IisConfiguredLogPath ([string]$centralDirectory)
        } else { $scope.Unknown++; $scope.QueryFailed = $true }
    } catch {
        if ($pendingQuery) { Add-CiipCommandResult -Display $pendingQuery -Errors $_ }
        $scope.Unknown++
        $scope.QueryFailed = $true
    }
    finally { if ($manager) { $manager.Dispose() } }
    # HTTP.sys writes its own error log outside the site log directories.
    if (-not $SiteName -and $env:SystemRoot) {
        try {
            $scope.Commands += 'Get-ItemProperty -LiteralPath ''HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'' (ErrorLoggingDir)'
            $parameters = Invoke-CiipCommand { Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction Stop } -Fields ErrorLoggingDir
            $base = [string]$parameters.ErrorLoggingDir
            if (-not $base) { $base = Join-Path $env:SystemRoot 'System32\LogFiles' }
            $httpErr = Join-Path ([Environment]::ExpandEnvironmentVariables($base)) 'HTTPERR'
            $scope.Commands += "Test-Path, Get-ChildItem -LiteralPath '$httpErr' -File"
            if ((Invoke-CiipCommand { Test-Path -LiteralPath $httpErr } -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $httpErr)") -and
                @(Invoke-CiipCommand { Get-ChildItem -LiteralPath $httpErr -File -Force -ErrorAction Stop } `
                    -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $httpErr) -File -Force -ErrorAction Stop").Count) {
                $scope.Roots += $httpErr
            }
        } catch { $scope.Unknown++ }
    }
    $scope
}

function Measure-IisLogPermissions($Scope) {
    $state = [ordered]@{Roots=0; Directories=0; Files=0; Unknown=[int]$Scope.Unknown; Exposed=0; Verdict='MANUAL'; Commands=@(); ExposedPaths=@(); UnknownPaths=@()}
    $parents = @($Scope.Parents | Sort-Object -Unique)
    $roots = @($Scope.Roots | Sort-Object -Unique)
    $checked = @{}
    foreach ($root in @($parents + $roots)) {
        try {
            $state.Commands += "Get-Item, Get-Acl -LiteralPath '$root'"
            $info = Invoke-CiipCommand { Get-Item -LiteralPath $root -Force -ErrorAction Stop } `
                -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $root) -Force -ErrorAction Stop"
            if ($info -isnot [IO.DirectoryInfo]) { throw '로그 디렉터리를 확인할 수 없습니다.' }
            for ($ancestor = $info; $null -ne $ancestor; $ancestor = $ancestor.Parent) {
                if (([int]$ancestor.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw '재분석 지점'
                }
            }
            $tree = $root -in $roots
            if ($tree) { $state.Roots++ }
            if ($tree) { $state.Commands += "Get-ChildItem, Get-Acl -LiteralPath '$root' 하위 전체" }
            $pending = New-Object 'System.Collections.Generic.Stack[System.IO.FileSystemInfo]'
            $pending.Push($info)
            $foundFile = $false
            while ($pending.Count -gt 0) {
                $entry = $pending.Pop()
                if (Test-CiipTemporaryPath $entry.FullName) { continue }
                if (([int]$entry.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) {
                    $state.Unknown++
                    $state.UnknownPaths += $entry.FullName
                    continue
                }
                if ($entry -isnot [IO.DirectoryInfo]) { $foundFile = $true }
                if (-not $checked.ContainsKey($entry.FullName)) {
                    $checked[$entry.FullName] = $true
                    if ($entry -is [IO.DirectoryInfo]) { $state.Directories++ } else { $state.Files++ }
                    try {
                        $verdict = Get-LogAclVerdict $entry.FullName
                        if ($verdict -eq 'VULNERABLE') { $state.Exposed++; $state.ExposedPaths += $entry.FullName }
                        elseif ($verdict -ne 'GOOD') { $state.Unknown++; $state.UnknownPaths += $entry.FullName }
                    } catch { $state.Unknown++; $state.UnknownPaths += $entry.FullName }
                }
                if ($entry -is [IO.DirectoryInfo] -and $tree) {
                    try {
                        foreach ($child in (Invoke-CiipCommand { Get-ChildItem -LiteralPath $entry.FullName -Force -ErrorAction Stop } `
                            -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $entry.FullName) -Force -ErrorAction Stop")) {
                            $pending.Push($child)
                        }
                    } catch { $state.Unknown++; $state.UnknownPaths += $entry.FullName }
                }
            }
            if ($tree -and -not $foundFile) { $state.Unknown++; $state.UnknownPaths += "$root (로그 파일 없음)" }
        } catch { $state.Unknown++; $state.UnknownPaths += $root }
    }
    if ($state.Exposed -gt 0) { $state.Verdict='VULNERABLE' }
    elseif ($state.Roots -gt 0 -and $state.Files -gt 0 -and $state.Unknown -eq 0) { $state.Verdict='GOOD' }
    $state
}
