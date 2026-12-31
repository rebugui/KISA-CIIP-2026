function Get-CiipEventLogPermissionResult([bool]$NullDacl, $Rules) {
    if ($NullDacl) { return 'VULNERABLE' }
    $everyoneAllow = $false
    $deny = $false
    $unknown = $false
    foreach ($rule in $Rules) {
        if ($null -eq $rule.Mask -or "$($rule.Mask)" -notmatch '\A-?[0-9]+\z') { $unknown = $true; continue }
        if ([long]$rule.Mask -eq 0) { continue }
        if (!$rule.Sid -or "$($rule.Sid)" -cnotmatch '\AS-[0-9]+(?:-[0-9]+)+\z') { $unknown = $true; continue }
        if ($rule.Kind -notin @('AccessAllowed', 'AccessDenied')) { $unknown = $true; continue }
        if ($rule.InheritOnly) {
            # A directory ACE can still grant access to child log files.
            if ($rule.Sid -eq 'S-1-1-0' -and $rule.Kind -eq 'AccessAllowed') { $unknown = $true }
            continue
        }
        if ($rule.Kind -eq 'AccessDenied') { $deny = $true }
        elseif ($rule.Sid -eq 'S-1-1-0') { $everyoneAllow = $true }
    }
    if ($everyoneAllow -and !$deny -and !$unknown) { return 'VULNERABLE' }
    if ($unknown -or ($everyoneAllow -and $deny)) { return 'MANUAL' }
    return 'GOOD'
}

function Get-CiipEventLogSystemDirectory {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        ([Environment]::Is64BitOperatingSystem -and ![Environment]::Is64BitProcess)) {
        throw 'Windows 네이티브 시스템 디렉터리 확인 필요'
    }
    [Environment]::SystemDirectory
}

function ConvertTo-CiipEventLogLocalPath([string]$Path, [string]$WindowsDirectory) {
    $expanded = [regex]::Replace($Path, '(?i)%(?:SystemRoot|windir)%',
        [Text.RegularExpressions.MatchEvaluator]{ param($match) $WindowsDirectory })
    $expanded = [Environment]::ExpandEnvironmentVariables($expanded).Replace('/', '\')
    if ($expanded -cnotmatch '\A[A-Za-z]:\\' -or $expanded -match '[\x00-\x1f\x7f*?"<>|]' -or $expanded -match '%[^%\\]+%' -or
        $expanded.Substring(2).Contains(':')) { throw '로컬 로그 경로 미확정' }
    $expanded = $expanded.TrimEnd('\')
    if ($expanded.Length -lt 3) { throw '로그 경로 미확정' }
    foreach ($part in $expanded.Substring(3).Split('\')) {
        if (!$part -or $part -in @('.', '..') -or $part -match '[. ]$') { throw '로그 경로 미확정' }
    }
    $expanded
}

function Get-CiipEventLogDriveType([string]$Root) {
    # Drive letters may refer to network mappings; do not traverse them.
    [string]([IO.DriveInfo]::new($Root).DriveType)
}

function Get-CiipEventLogSecurityDescriptor([string]$Path) {
    $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $Path -ErrorAction Stop } `
        -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop"
    if ($null -eq $acl) { throw 'ACL 조회 결과 없음' }
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $rules = @(
        foreach ($ace in $raw.DiscretionaryAcl) {
            [pscustomobject]@{
                Sid = $ace.SecurityIdentifier.Value
                Kind = [string]$ace.AceType
                Mask = $ace.AccessMask
                InheritOnly = (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0)
                IsInherited = (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::Inherited) -ne 0)
            }
        }
    )
    [pscustomobject]@{ NullDacl = ($null -eq $raw.DiscretionaryAcl); Rules = $rules }
}

function Get-CiipEventLogAclEvidence {
    $evidence = [Collections.Generic.List[string]]::new()
    $paths = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::OrdinalIgnoreCase)
    $unknown = $false
    $violation = $false
    $checked = 0
    $ciipSystemVerified = $false
    $configurationCount = 0
    $commands = [Collections.Generic.List[string]]::new()
    try {
        $system = Get-CiipEventLogSystemDirectory
        if (!$system -or $system -cnotmatch '\A[A-Za-z]:\\.+\\[^\\]+\z') { throw '시스템 경로 미확정' }
        $windows = $system.Substring(0, $system.LastIndexOf('\'))
        $system = ConvertTo-CiipEventLogLocalPath $system $windows
        $paths[$system + '\winevt\Logs'] = $false
        $paths[$system + '\LogFiles'] = $false
        try {
            $commands.Add("Get-WinEvent -ListLog '*' -Force")
            Invoke-CiipCommand { Get-WinEvent -ListLog '*' -Force -ErrorAction Stop } | ForEach-Object {
                $configurationCount++
                try {
                    $file = ConvertTo-CiipEventLogLocalPath $_.LogFilePath $windows
                    $directory = $file.Substring(0, $file.LastIndexOf('\'))
                    if ($directory.Length -le 2) { throw '로그 디렉터리 미확정' }
                    $paths[$directory] = $true
                } catch {
                    $unknown = $true
                    $evidence.Add('- 이벤트 로그 경로: 미확정 (접근 생략)')
                }
            }
        } catch {
            $unknown = $true
            $evidence.Add('- 이벤트 로그 구성: 전체 조회 미완료')
        }
        if (!$configurationCount) {
            $unknown = $true
            $evidence.Add('- 이벤트 로그 구성: 조회 결과 없음')
        }
        foreach ($path in $paths.Keys) {
            try {
                $driveType = Get-CiipEventLogDriveType $path.Substring(0, 3)
                if ($driveType -notin @('Fixed', 'Removable', 'Ram', 'CDRom')) {
                    $unknown = $true
                    $evidence.Add("- ${path}: 로컬 드라이브 종류 미확정 ($driveType); 경로 접근 생략.")
                    continue
                }
                # Inspect each component before descending, including optional paths.
                $components = @($path.Substring(0, 3))
                $cursor = $path.Substring(0, 2)
                foreach ($part in $path.Substring(3).Split('\')) {
                    $cursor += '\' + $part
                    $components += $cursor
                }
                $missing = $false
                foreach ($component in $components) {
                    $commands.Add("Test-Path -LiteralPath '$component'")
                    if (!(Invoke-CiipCommand { Test-Path -LiteralPath $component -ErrorAction Stop } `
                        -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $component) -ErrorAction Stop")) { $missing = $true; break }
                    $commands.Add("Get-Item -LiteralPath '$component' -Force")
                    $info = Invoke-CiipCommand { Get-Item -LiteralPath $component -Force -ErrorAction Stop } `
                        -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $component) -Force -ErrorAction Stop"
                    if (!$info.PSIsContainer -or
                        (([int]$info.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0)) {
                        throw '디렉터리 실경로 또는 재분석 지점 확인 필요'
                    }
                    if ($component -eq $system) { $ciipSystemVerified = $true }
                }
                if ($missing) {
                    $evidence.Add("- ${path}: 디렉터리 없음.")
                    if ($paths[$path]) { $unknown = $true }
                    continue
                }
                $commands.Add("Get-Acl -LiteralPath '$path'")
                $descriptor = Get-CiipEventLogSecurityDescriptor $path
                if ($null -eq $descriptor -or $null -eq $descriptor.NullDacl -or
                    $descriptor.NullDacl -isnot [bool] -or
                    ($null -eq $descriptor.Rules -and !$descriptor.NullDacl)) { throw 'ACL 구조 미확정' }
                $verdict = Get-CiipEventLogPermissionResult $descriptor.NullDacl $descriptor.Rules
                $checked++
                $evidence.Add("- ${path}: NULL DACL $(if ($descriptor.NullDacl) { '있음' } else { '없음' }), ACE $(@($descriptor.Rules).Count)개")
                foreach ($rule in $descriptor.Rules) {
                    $evidence.Add("- ACE: SID $($rule.Sid), 종류 $($rule.Kind), 마스크 $($rule.Mask), 상속 전용 $(if ($rule.InheritOnly) { '예' } else { '아니요' }), 상속됨 $(if ($rule.IsInherited) { '예' } else { '아니요' })")
                }
                if ($verdict -eq 'VULNERABLE') { $violation = $true }
                elseif ($verdict -eq 'MANUAL') { $unknown = $true }
            } catch {
                $unknown = $true
                $evidence.Add("- ${path}: ACL/실경로 조회 미완료 ($($_.Exception.GetType().Name)).")
            }
        }
    } catch {
        $unknown = $true
        $evidence.Add("- Windows 로그 경로: 확인 불가 ($($_.Exception.GetType().Name)).")
    }
    $result = if ($violation) { 'VULNERABLE' } elseif ($unknown -or !$checked) { 'MANUAL' } else { 'GOOD' }
    $summary = switch ($result) {
        'VULNERABLE' { '확인한 로그 디렉터리에 Everyone의 접근 허용 또는 NULL DACL이 있습니다.' }
        'MANUAL' { '로그 경로 수집 범위와 SID, 허용·거부 및 자식 로그 파일의 상속 권한을 확인하세요.' }
        'GOOD' { '조회한 로그 디렉터리의 접근 권한에 Everyone 허용이 없습니다.' }
    }
    # Only inspect the extra directory when a local event log is actually present.
    if ($ciipSystemVerified -and !$paths.ContainsKey("$system\config")) {
        try {
            $configDir = "$system\config"
            $ciipLogLabel = if ($unknown) { '로그 (등록 여부 미확인)' } else { '미등록 로그' }
            $logFiles = @(Invoke-CiipCommand {
                $configItem = Get-Item -LiteralPath $configDir -Force -ErrorAction Stop
                if (!$configItem.PSIsContainer -or ($configItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw '실경로 미확인'
                }
                foreach ($candidate in (Get-ChildItem -LiteralPath $configDir -File -Filter '*.evt*' -Force -ErrorAction Stop)) {
                    if ($candidate.Extension -notin '.evt','.evtx' -or ($candidate.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
                    $stream = $candidate.OpenRead()
                    try {
                        $header = [byte[]]::new(8)
                        if ($stream.Read($header,0,8) -ne 8) { throw '헤더 미확인' }
                        $signature = [Text.Encoding]::ASCII.GetString($header)
                        if ($signature.StartsWith('ElfFile') -or $signature.Substring(4) -eq 'LfLe') { $candidate.Name }
                    } finally { $stream.Dispose() }
                }
            } -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $configDir) -File -Filter '*.evt*' -Force -ErrorAction Stop (로그 헤더 확인)")
            if ($logFiles.Count) {
                $extraAcl = Get-CiipEventLogSecurityDescriptor $configDir
                if ($null -eq $extraAcl.NullDacl) { throw 'ACL 미확인' }
                $evidence.Add("- 참고 $configDir $($ciipLogLabel): $($logFiles.Count)개, NULL DACL $($extraAcl.NullDacl)")
                foreach ($rule in $extraAcl.Rules) {
                    $evidence.Add("- 참고 config ACE: SID $($rule.Sid), 종류 $($rule.Kind), 마스크 $($rule.Mask)")
                }
            } elseif ($unknown) { $evidence.Add('- 참고 config 이벤트 로그: 없음') }
            else { $evidence.Add('- 참고 config 미등록 이벤트 로그: 없음') }
        } catch { $evidence.Add('- 참고 config 미등록 이벤트 로그·권한: 확인 불가') }
    }
    [pscustomobject]@{ Result = $result; Summary = $summary; Output = ($evidence -join "`n")
        Command = $(if ($commands.Count) { @($commands | Select-Object -Unique) -join '; ' } else { '실행 없음: 로그 경로 수집 전 중단' }) }
}
