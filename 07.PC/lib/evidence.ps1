function Read-OperatorStatement {
    param([string]$ItemId, [string]$Summary)
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        [Console]::Error.WriteLine("[$ItemId] $Summary")
        [Console]::Error.WriteLine("위 현황과 판단 기준을 확인하고 담당자 진술을 입력하세요. 첫 줄 Enter로 건너뛰고 한 줄에 . 을 쓰면 마칩니다.")
    } catch { }
    while ($true) {
        try { $line = [Console]::ReadLine() } catch { $line = $null }
        if ($null -eq $line) {
            $script:EvidenceInputEnded = $true
            break
        }
        if ($line -eq '.' -or ($lines.Count -eq 0 -and $line -eq '')) { break }
        $lines.Add($line)
    }
    return ($lines -join [Environment]::NewLine)
}

function Get-CiipStatementStatus {
    param([string]$Statement)
    if ($script:EvidenceInputEnded) {
        if ($Statement) { return "입력 도중 종료" }
        return "입력 종료"
    }
    if ($Statement) { return "답변" }
    return "입력 건너뜀"
}

# .NET 7 이상 Unix에서는 보고서를 생성하는 순간부터 소유자만 접근하도록 한다.
function New-CiipReportDirectory {
    param([string]$Path)
    $ErrorActionPreference = 'Stop'
    if ([Environment]::Version.Major -ge 7 -and ([Environment]::OSVersion.Platform -eq [PlatformID]::Unix)) {
        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        # CreateDirectory의 권한 인수는 마지막 경로에만 적용된다.
        $pending = [Collections.Generic.Stack[string]]::new()
        $directory = [IO.DirectoryInfo]::new($fullPath)
        while ($null -ne $directory -and -not $directory.Exists) {
            $pending.Push($directory.FullName)
            $directory = $directory.Parent
        }
        while ($pending.Count -gt 0) {
            [void][IO.Directory]::CreateDirectory($pending.Pop(), [IO.UnixFileMode]'UserRead,UserWrite,UserExecute')
        }
    } else {
        New-Item -Path $Path -ItemType Directory -Force -ErrorAction Stop | Out-Null
    }
}

function Write-CiipReportFile {
    param([string]$Path, [string[]]$Lines)
    $ErrorActionPreference = 'Stop'
    if ([Environment]::Version.Major -ge 7 -and ([Environment]::OSVersion.Platform -eq [PlatformID]::Unix)) {
        $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $options = [IO.FileStreamOptions]::new()
        $options.Mode = [IO.FileMode]::CreateNew
        $options.Access = [IO.FileAccess]::Write
        $options.UnixCreateMode = [IO.UnixFileMode]'UserRead,UserWrite'
        $writer = [IO.StreamWriter]::new($fullPath, [Text.UTF8Encoding]::new($false), $options)
        try {
            foreach ($line in $Lines) { $writer.WriteLine($line) }
        } finally {
            $writer.Dispose()
        }
    } else {
        $Lines | Out-File -LiteralPath $Path -Encoding UTF8 -NoClobber -ErrorAction Stop
    }
}

function ConvertTo-CiipArgument([string]$Argument) {
    return "'" + $Argument.Replace("'", "''") + "'"
}

function ConvertTo-CiipLines([string]$Text) {
    return ($Text -replace '\r?\n', [Environment]::NewLine)
}

function New-CiipPrivateDirectory([string]$Path, $Sid, [switch]$Fresh) {
    $ErrorActionPreference = 'Stop'
    $dir = [IO.DirectoryInfo]::new($Path)
    $existing = $dir.Exists
    if ($existing -and $Fresh) { throw '이미 사용 중인 임시 폴더입니다.' }
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Unix) {
        $mode = [IO.UnixFileMode]'UserRead,UserWrite,UserExecute'
        [void][IO.Directory]::CreateDirectory($Path, $mode)
        $entry = Microsoft.PowerShell.Management\Get-Item -LiteralPath $Path -Force
        if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw '임시 폴더 연결 경로입니다.' }
        if ($entry.User -cne [Environment]::UserName) { throw [UnauthorizedAccessException]::new() }
        if ([IO.File]::GetUnixFileMode($Path) -ne $mode) { throw '임시 폴더 권한 확인 실패' }
        return
    }

    # FAT 및 일부 공유 폴더는 ACL을 지원하지 않는다. 실패한 경우에도 실제 생성과
    # 재분석 지점 검사는 생략하지 않는다. 매 실행의 하위 디렉터리는 재사용하지 않는다.
    if (!$existing) {
        try {
            $security = [Security.AccessControl.DirectorySecurity]::new()
            $security.SetOwner($Sid)
            $security.SetAccessRuleProtection($true, $false)
            $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $Sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            # secedit의 보안 서비스가 내보내기 파일과 로그를 쓸 수 있어야 한다.
            $systemSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
            if ($Sid.Value -ne $systemSid.Value) {
                $security.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                    $systemSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
            }
            if ($PSVersionTable.PSEdition -eq 'Desktop') { $dir.Create($security) }
            else { [IO.FileSystemAclExtensions]::Create($dir, $security) }
        } catch { $dir.Create() }
    }
    $attributes = [IO.File]::GetAttributes($Path)
    if (!($attributes -band [IO.FileAttributes]::Directory) -or
        ($attributes -band [IO.FileAttributes]::ReparsePoint)) { throw '임시 폴더 연결 경로입니다.' }
    if (!$existing -or !$Sid) { return }
    try {
        $acl = Microsoft.PowerShell.Security\Get-Acl -LiteralPath $Path -ErrorAction Stop
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    } catch {
        # ACL을 확인할 수 없는 공유 폴더에서는 기존 하위 폴더를 사용하지 않는다.
        return
    }
    if ($owner -and $owner.Value -ne $Sid.Value) { throw [UnauthorizedAccessException]::new() }
}

function Start-CiipWorkspace([string]$Root) {
    $ErrorActionPreference = 'Stop'
    $results = [IO.Path]::Combine($Root, 'results')
    if (![IO.Directory]::Exists($results)) { New-CiipReportDirectory $results }
    if ([IO.File]::GetAttributes($results) -band [IO.FileAttributes]::ReparsePoint) {
        throw '결과 폴더 연결 경로는 사용할 수 없습니다.'
    }
    $sid = $null
    $account = [Environment]::UserName -replace '[^A-Za-z0-9_-]', '_'
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Unix) {
        try {
            $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
            if ($sid) { $account = $sid.Value }
        } catch { $sid = $null }
    }
    # 같은 폴더의 다른 점검이 끝나면서 빈 tmp를 지울 수 있으므로 다시 시도한다.
    for ($attempt = 1; ; $attempt++) {
        try {
            $base = [IO.Path]::Combine($results, 'tmp')
            try {
                New-CiipPrivateDirectory $base $sid
                $work = [IO.Path]::Combine($base, [guid]::NewGuid().ToString('N'))
                New-CiipPrivateDirectory $work $sid -Fresh
            } catch [UnauthorizedAccessException] {
                $base = [IO.Path]::Combine($results, "tmp-$account")
                New-CiipPrivateDirectory $base $sid
                $work = [IO.Path]::Combine($base, [guid]::NewGuid().ToString('N'))
                New-CiipPrivateDirectory $work $sid -Fresh
            }
            break
        } catch {
            if ($attempt -ge 8) { throw }
            Start-Sleep -Milliseconds 50
        }
    }
    # 지워진 tmp는 하위 폴더를 만들 때 기본 권한으로 다시 생기므로 소유자 전용으로 되돌린다.
    if ([Environment]::OSVersion.Platform -eq [PlatformID]::Unix -and
        !([IO.File]::GetAttributes($base) -band [IO.FileAttributes]::ReparsePoint)) {
        [IO.File]::SetUnixFileMode($base, [IO.UnixFileMode]'UserRead,UserWrite,UserExecute')
    }
    $script:CiipWorkspace = @{Path=$work; Base=$base; TMP=$env:TMP; TEMP=$env:TEMP; TMPDIR=$env:TMPDIR}
    if ($ciipBatchGuard) { $ciipBatchGuard.Workspace = $script:CiipWorkspace }
    $env:TMP = $work
    $env:TEMP = $work
    $env:TMPDIR = $work
}

function Stop-CiipWorkspace($work = $script:CiipWorkspace) {
    if (!$work) { return }
    $script:CiipWorkspace = $null
    if ($ciipBatchGuard) { $ciipBatchGuard.Workspace = $null }
    $env:TMP = $work.TMP
    $env:TEMP = $work.TEMP
    $env:TMPDIR = $work.TMPDIR
    try {
        if (([IO.File]::GetAttributes($work.Base) -band [IO.FileAttributes]::ReparsePoint) -or
            ([IO.File]::GetAttributes($work.Path) -band [IO.FileAttributes]::ReparsePoint)) { return }
        # 다른 점검이 공유 부모를 확인하는 중일 수 있으므로 이번 실행 폴더만 지운다.
        [IO.Directory]::Delete($work.Path, $true)
    } catch {
        # 임시 폴더 정리 실패가 보고서 저장을 막지 않도록 한다.
    }
}

function Test-CiipTemporaryPath([string]$Path) {
    if (!$script:CiipWorkspace -or !$Path) { return $false }
    $results = [IO.Path]::GetDirectoryName($script:CiipWorkspace.Base)
    $separator = [IO.Path]::DirectorySeparatorChar
    try { $full = [IO.Path]::GetFullPath($Path).TrimEnd($separator) }
    catch { return $false }
    $comparison = if ($separator -eq '\') { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $prefix = $results + $separator
    if (!$full.StartsWith($prefix, $comparison)) { return $false }
    $folder = $full.Substring($prefix.Length).Split($separator)[0]
    return $folder -eq 'tmp' -or $folder -like 'tmp-*'
}

function Start-CiipCommandLog {
    $script:CiipCommands = [Collections.Generic.List[string]]::new()
    $script:CiipOutputs = [Collections.Generic.List[string]]::new()
    if ($script:CiipItemRoot -and [IO.Path]::GetFileName($MyInvocation.ScriptName) -match '^(W|P|WEB|D)([0-9]{2})_check\.ps1$') {
        $prefix = if ($Matches[1] -eq 'P') { 'PC' } else { $Matches[1] }
        $id = "$prefix-$($Matches[2])"
        try { Start-CiipWorkspace $script:CiipItemRoot }
        catch {
            $script:CiipWorkspaceFailed = $true
            Save-DualResult -ItemId $id -ItemName $id -Status '수동진단' -FinalResult 'MANUAL' `
                -InspectionSummary '임시 폴더를 안전하게 만들 수 없습니다. results/tmp 소유자와 권한을 확인하세요.' `
                -CommandResult "- 임시 폴더: 확인 불가 ($($_.Exception.GetType().Name))" `
                -CommandExecuted '실행 없음: 임시 폴더 준비 실패' -ScriptDir $script:CiipItemRoot
            exit 0
        }
    }
}

function Protect-CiipText([string]$Text) {
    # 점검 도구가 만든 명령 문장에만 쓴다. 읽은 값은 원문으로 남긴다.
    return ($Text -replace '(?i)(\b(?:password|pwd)\s*=\s*)(?:"(?:[^"]|"")*"|''(?:[^'']|'''')*''|\{(?:[^}]|}})*\}|[^;\r\n]*)', '$1(비밀번호 생략)')
}

function Format-CiipValue($Value) {
    if ($null -eq $Value) { return '(값 없음)' }
    if ($Value -is [securestring] -or $Value -is [pscredential]) { return '(비밀번호 생략)' }
    if ($Value -is [string]) {
        if (!$Value.Length) { return '(빈 값)' }
        return $Value
    }
    if ($Value -is [datetime] -or $Value -is [datetimeoffset]) {
        return $Value.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Value -is [ValueType] -or $Value -is [version] -or $Value -is [uri] -or
        $Value.GetType().FullName -like 'System.Security.Principal.*') { return [string]$Value }
    if ($Value -is [byte[]]) { return [BitConverter]::ToString($Value) }
    if ($Value -is [array] -and !@($Value | Where-Object { $_ -isnot [string] -and $_ -isnot [ValueType] }).Count) {
        return $Value -join "`n"
    }
    return "(개체: $($Value.GetType().Name))"
}

function Format-CiipProperties($Record, [string[]]$Fields, [hashtable]$Nested, [string]$Prefix = '', [switch]$Explicit) {
    if ($Fields -and $Record -is [Collections.IDictionary]) {
        $selected = [ordered]@{}
        foreach ($field in $Fields) {
            if ($Record.Contains($field)) { $selected[$field] = $Record[$field] }
        }
        $Record = [pscustomobject]$selected
    }
    $requested = @()
    if ($Explicit) { $requested = $Fields }
    elseif ($Nested) {
        foreach ($field in $Nested.Keys) {
            if ($Nested[$field] -is [hashtable]) { $requested += $field; $Explicit = $true }
        }
    }
    foreach ($property in $Record.PSObject.Properties) {
        $key = $property.Name
        if ($Fields -and $key -notin $Fields) { continue }
        if ($key -in 'PSPath','PSParentPath','PSChildName','PSDrive','PSProvider','CimClass','CimInstanceProperties','CimSystemProperties') { continue }
        $label = $Prefix + $key
        try {
            if ($Explicit) { $value = $property.get_Value() } else { $value = $property.Value }
            if ($key -eq 'SID' -and $null -ne $value -and $value.PSObject.Properties['Value']) { $value = $value.Value }
            $many = $value -is [Collections.IEnumerable] -and $value -isnot [string]
            if ($many -and $value.Count -eq 0) { "${label}: (개체 0개)"; continue }
            if ($value -is [byte[]]) { "${label}: $([BitConverter]::ToString($value))"; continue }
            $i = 0
            foreach ($part in @($value)) {
                $name = if ($many) { "$label[$i]" } else { $label }
                if ($null -ne $part -and $Nested -and $Nested[$key]) {
                    $selection = $Nested[$key]
                    if ($selection -is [hashtable]) {
                        # Each level consumes one explicit selection. Never follow other references.
                        Format-CiipProperties $part @($selection.Keys) $selection "$name." -Explicit
                    } else {
                        Format-CiipProperties $part $selection $null "$name." -Explicit:$Explicit
                    }
                } else {
                    "${name}: $(Format-CiipValue $part)"
                }
                $i++
            }
        } catch { "${label}: (조회 오류: $($_.Exception.GetType().Name))" }
    }
    foreach ($key in $requested) {
        if ($null -eq $Record.PSObject.Properties[$key]) { "$Prefix${key}: (값 없음)" }
    }
}

# Use caller-side collection and Add-CiipCommandResult for -ErrorVariable,
# array-valued properties and values that depend on the caller's automatic variables.
function Invoke-CiipCommand {
    [CmdletBinding()]
    param([Parameter(Mandatory,Position=0)][Alias('Query')][scriptblock]$ciipBlock,
          [Alias('Display')][string]$ciipDisplay, [Alias('Fields')][string[]]$ciipFields,
          [Alias('Nested')][hashtable]$ciipNested, [Alias('Native')][switch]$ciipNative)
    if (!$ciipDisplay) { $ciipDisplay = $ciipBlock.ToString().Trim() }
    $ciipRows = [Collections.Generic.List[object]]::new()
    $ciipFailure = $null
    $ciipPrevious = if ($Error.Count) { $Error[0] }
    try {
        Invoke-Command -ScriptBlock $ciipBlock | ForEach-Object {
            $ciipRows.Add($_)
            $PSCmdlet.WriteObject($_, $false)
        }
    } catch {
        $ciipFailure = $_
        throw
    } finally {
        if (!$ciipFailure -and $Error.Count -and ![object]::ReferenceEquals($ciipPrevious, $Error[0])) {
            $ciipFailure = $Error[0]
        }
        Add-CiipCommandResult -Display $ciipDisplay -Value $ciipRows.ToArray() -Errors $ciipFailure `
            -Fields $ciipFields -Nested $ciipNested -Native:$ciipNative
    }
}

# Never return a second copy of the collected value to the caller's pipeline.
function Add-CiipCommandResult {
    param([string]$Display, [AllowNull()]$Value, $Errors, [string[]]$Fields, [hashtable]$Nested, [switch]$Native)
    if (!(Get-Variable CiipCommands -Scope Script -ErrorAction SilentlyContinue) -or $null -eq $script:CiipCommands) { return }
    $lines = [Collections.Generic.List[string]]::new()
    $number = 0
    try {
        if (!$Fields) {
            switch -Regex ($Display) {
                '^Get-Service\b' { $Fields = 'Name','DisplayName','Status','StartType' }
                '^Get-Process\b' { $Fields = 'Id','ProcessName','Path' }
                '^Get-WinEvent\b' { $Fields = 'LogName','LogFilePath','MaximumSizeInBytes','LogMode','IsEnabled' }
                '^Get-Acl\b' {
                    $Fields = 'Path','Owner','Access','Sddl'
                    $Nested = @{ Access = 'IdentityReference','FileSystemRights','RegistryRights','AccessControlType','IsInherited','InheritanceFlags','PropagationFlags' }
                }
            }
        }
        foreach ($ciipEntry in $Value) {
            $number++
            try {
                if ($ciipEntry -is [System.Management.Automation.ErrorRecord]) {
                    $lines.Add("(오류: $($ciipEntry.Exception.GetType().Name))")
                }
                elseif ($ciipEntry -is [string]) { $lines.Add($ciipEntry) }
                elseif ($null -eq $ciipEntry -or $ciipEntry -is [ValueType] -or $ciipEntry -is [securestring] -or $ciipEntry -is [pscredential]) {
                    $lines.Add((Format-CiipValue $ciipEntry))
                } else {
                    if (!$Fields -and $ciipEntry -is [IO.FileSystemInfo]) {
                        $Fields = 'FullName','Name','Attributes','PSIsContainer','Length','LastWriteTime'
                    }
                    if ($number -eq 1 -and $Fields) { $lines.Add("(표시 속성: $($Fields -join ', '))") }
                    if ($number -gt 1) { $lines.Add('') }
                    $lines.Add("[$number]")
                    foreach ($line in (Format-CiipProperties $ciipEntry $Fields $Nested)) { $lines.Add($line) }
                }
            } catch { $lines.Add("(조회 오류: $($_.Exception.GetType().Name))") }
        }
        foreach ($problem in $Errors) {
            if ($null -ne $problem) { $lines.Add("(오류: $($problem.Exception.GetType().Name))") }
        }
        if ($Native) {
            if (!$lines.Count) { $lines.Add("(출력 없음, 종료코드 $LASTEXITCODE)") }
            elseif ($LASTEXITCODE) { $lines.Add("(종료코드 $LASTEXITCODE)") }
        } elseif (!$lines.Count) { $lines.Add('(출력 없음)') }
    } catch { $lines.Add("(조회 오류: $($_.Exception.GetType().Name))") }
    $safe = Protect-CiipText $Display
    $script:CiipCommands.Add($safe)
    $script:CiipOutputs.Add('$ ' + $safe + "`n" + ($lines -join "`n"))
}

function Read-CiipIisSites($manager) {
    try { $sites = $manager.Sites }
    catch {
        Add-CiipCommandResult -Display '$manager.Sites' -Errors $_
        throw
    }
    if ($null -eq $sites) {
        Add-CiipCommandResult -Display '$manager.Sites' -Value '확인 불가 (사이트 목록이 반환되지 않음)'
        throw 'IIS 사이트 목록 조회 실패'
    }
    Add-CiipCommandResult -Display '$manager.Sites' -Value $sites -Fields Name,Bindings -Nested @{Bindings='Protocol','BindingInformation'}
    # 빈 컬렉션도 null이 되지 않게 한 객체로 반환한다.
    return ,$sites
}

function Show-CiipQuestionBlock {
    param([string]$Block, [string]$Previous, [switch]$Preliminary)
    if (!$Block -or [string]::Equals($Block, $Previous, [StringComparison]::Ordinal)) { return }
    if ($Preliminary) {
        [Console]::Error.WriteLine('자료를 받기 전 결과입니다. 제출한 자료에 따라 바뀔 수 있습니다.')
    }
    [Console]::Error.WriteLine($Block)
}

function New-CiipTextBlock {
    param([string]$ItemId, [string]$ItemName, [string]$Summary, [string]$Result,
          [string]$Facts, [string]$Command, [string]$Target, [string]$ResponseStatus,
          [string]$Statement, [string]$Purpose, [string]$Threat, [string]$Good,
          [string]$Bad, [string]$Action)
    $bar = '=' * 60
    $bar
    "[$ItemId]$ItemName"
    $bar
    "[$ItemId-START]"
    ''
    if ($Result -eq 'ERROR') {
        "점검 결과를 받지 못했습니다: $Summary"
    } else {
        $Summary
        ''
        '[현황]'
        $parts = $Facts -split '(?m)^\[원본 출력\]\r?(?:\n|$)', 2
        $factsText = $parts[0].Trim([char[]]"`r`n")
        if ($factsText) { $factsText }
        if ($Target) { "- 점검 대상: $Target" }
        if (!$factsText -and !$Target) { '- 확인한 내용 없음' }
        ''
        '[실행 명령 및 결과]'
        if ($parts.Count -eq 2) { $parts[1].TrimEnd([char[]]"`r`n") }
        elseif ($Command -like '실행 없음: *') { "(실행한 명령 없음: $($Command.Substring(7)))" }
        elseif (!$Command) { '(실행한 명령 없음: 사유 기록 없음)' }
        else {
            $Command
            '(원본 출력 기록 없음)'
        }
        if (!$ResponseStatus -and $Statement) { $ResponseStatus = '답변' }
        if ($ResponseStatus -and $ResponseStatus -ne '미질문') {
            ''
            "응답 상태: $ResponseStatus"
            "담당자 진술: $Statement"
        }
    }
    ''
    "[$ItemId-END]"
    ''
    "[$ItemId]Result : $Result"
    ''
    if ($Result -ne 'ERROR') {
        '[참고]'
        "진단 목적: $Purpose"
        "보안 위협: $Threat"
        "양호 기준: $Good"
        "취약 기준: $Bad"
        "조치 방법: $Action"
        ''
    }
    $bar
}
