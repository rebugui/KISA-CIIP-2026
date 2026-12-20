function Read-OperatorStatement {
    param([string]$ItemId, [string]$Summary)
    $lines = [System.Collections.Generic.List[string]]::new()
    [Console]::Error.WriteLine("[$ItemId] $Summary")
    [Console]::Error.WriteLine("담당자 진술을 입력하세요. 첫 줄 Enter로 건너뛰고 한 줄에 . 을 쓰면 마칩니다.")
    while ($true) {
        $line = [Console]::ReadLine()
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
