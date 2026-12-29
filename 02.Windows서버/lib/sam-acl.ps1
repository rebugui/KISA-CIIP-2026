function Get-CiipSamPermissionResult($OwnerSid, [bool]$NullDacl, $Rules, [switch]$RequireFullControl) {
    $approved = @('S-1-5-18', 'S-1-5-32-544')
    if ($NullDacl) { return 'VULNERABLE' }
    $grants = @{}
    $otherGrant = $false
    $deny = $false
    $unknown = $false
    foreach ($rule in $Rules) {
        if ($rule.InheritOnly -or $rule.Mask -eq 0) { continue }
        switch ($rule.Kind) {
            'AccessAllowed' {
                if (-not $rule.Sid) { $unknown = $true }
                elseif ($rule.Sid -notin $approved) { $otherGrant = $true }
                else { $grants[$rule.Sid] = ([int]$grants[$rule.Sid] -bor [int]$rule.Mask) }
            }
            'AccessDenied' { $deny = $true }
            default { $unknown = $true }
        }
    }
    if ($otherGrant -and -not $deny -and -not $unknown) { return 'VULNERABLE' }
    if ($otherGrant -or $unknown -or $OwnerSid -notin $approved) { return 'MANUAL' }
    if ($RequireFullControl) {
        # W-46 explicitly requires full control for SYSTEM and Administrators.
        foreach ($sid in $approved) {
            if ($deny -or (([int]$grants[$sid] -band 2032127) -ne 2032127)) { return 'MANUAL' }
        }
    }
    return 'GOOD'
}

function Format-CiipSamRules($Rules) {
    foreach ($rule in $Rules) {
        if ($rule.InheritOnly -or $rule.Mask -eq 0) { continue }
        $kind = switch ($rule.Kind) { 'AccessAllowed' { '허용' } 'AccessDenied' { '거부' } default { $rule.Kind } }
        $trustee = if ($rule.Sid) { $rule.Sid } else { 'SID 확인 불가' }
        $note = if ($rule.Kind -eq 'AccessAllowed' -and $rule.Sid -notin @('S-1-5-18', 'S-1-5-32-544')) { ' (SYSTEM·Administrators 외)' } else { '' }
        "- ${kind}: $trustee, 권한 0x$('{0:X}' -f $rule.Mask)$note"
    }
}

function Get-CiipSamAclEvidence([switch]$RequireFullControl) {
    $finalResult = 'MANUAL'
    $summary = '실제 SAM 파일의 소유자와 액세스 제어 목록을 확인하세요.'
    $commandOutput = 'SAM 파일 접근 권한을 확인할 수 없습니다.'
    $commandExecuted = '실행 없음: SAM 경로 확인 전 중단'
    $commands = [Collections.Generic.List[string]]::new()
    try {
        if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
            ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
            throw 'Windows 네이티브 시스템 디렉터리를 확인할 수 없습니다.'
        }
        $system = [Environment]::SystemDirectory
        $config = Join-Path $system 'config'
        $path = Join-Path $config 'SAM'
        foreach ($entry in @((Split-Path $system -Parent), $system, $config, $path)) {
            $commands.Add("Get-Item -LiteralPath '$entry' -Force")
            $commandExecuted = $commands -join '; '
            $info = Invoke-CiipCommand { Get-Item -LiteralPath $entry -Force -ErrorAction Stop } `
                -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $entry) -Force -ErrorAction Stop"
            if ((([int]$info.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
                ($entry -eq $path -and $info -isnot [IO.FileInfo])) { throw '로컬 SAM 실경로 확인 필요' }
        }
        $commandExecuted += "; Get-Acl -LiteralPath '$path'"
        $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $path -ErrorAction Stop } `
            -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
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
        $finalResult = Get-CiipSamPermissionResult $raw.Owner.Value ($null -eq $raw.DiscretionaryAcl) $rules -RequireFullControl:$RequireFullControl
        $commandOutput = "- SAM 소유자 SID: $($raw.Owner.Value)`n- ACE 수: $($rules.Count)개"
        if ($null -eq $raw.DiscretionaryAcl) { $commandOutput += "`n- 액세스 제어 목록: 없음 (모든 계정 허용)" }
        foreach ($line in (Format-CiipSamRules $rules)) { $commandOutput += "`n$line" }
        if ($finalResult -eq 'GOOD') {
            $summary = 'SAM 파일의 접근 권한과 소유자가 SYSTEM 또는 기본 Administrators 그룹으로 제한됩니다.'
        } elseif ($finalResult -eq 'VULNERABLE') {
            $summary = 'SAM 파일에 SYSTEM 및 기본 Administrators 그룹 외의 접근 권한이 부여되어 있습니다.'
        } else {
            $summary = 'SAM 소유자, 허용 및 거부 규칙의 적용 순서 또는 특수 ACE를 확인하세요.'
        }
    } catch {
        $commandOutput = "- SAM 파일 접근 권한: 확인 불가 ($($_.Exception.GetType().Name))"
    }
    [pscustomobject]@{ Result=$finalResult; Summary=$summary; Output=$commandOutput; Command=$commandExecuted }
}
