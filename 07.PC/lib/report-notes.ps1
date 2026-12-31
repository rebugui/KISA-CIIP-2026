# Report-only lookups. Return text to the caller after the inspection has completed.
function Format-CiipNoteText([string]$Text) {
    if ($Text -match '-----BEGIN [^-]*PRIVATE KEY') { return '민감한 값 생략' }
    # Remove labelled lines before formatting the registry value for either report.
    $label = '(?:비밀번호|암호)["''\s]*[:=：＝]'
    $omitNext = $false
    $lines = foreach ($line in ($Text -split '\r\n|\r|\n')) {
        if ([string]::IsNullOrWhiteSpace($line)) {
            $line
            continue
        }
        if ($omitNext -or $line -match $label) {
            '(민감한 값이 있을 수 있는 줄 생략)'
            $omitNext = $line -match ($label + '\s*$')
        } else {
            $line
        }
    }
    $Text = $lines -join "`n"
    if ($Text -match '(?i)(?:password|passwd|pwd|secret|token|credential|api[_-]?key)["''\s]*[:=]') {
        return '민감한 값 생략'
    }
    # Omit the complete URL, including user information and query parameters.
    $safeText = $Text -replace '(?i)[a-z][a-z0-9+.-]*://[^\s]+', '(URL 생략)'
    return Format-CiipValue ($safeText -replace '[\r\n]+', ' ')
}

function Get-CiipV3NoteScope($Products, [string]$Version) {
    $unversioned = $false
    foreach ($product in $Products) {
        $title = [string]$product.displayName
        if ($title -notmatch '\bV3\b') { continue }
        if ($title -match '\bV3\b.*?\b(\d+\.\d+)\b') {
            if ($Matches[1] -eq $Version) { return '등록 버전 일치' }
        } else { $unversioned = $true }
    }
    if ($unversioned) { return '등록 버전 미확인, 설치 제품과 연결 미확정' }
}
function Get-CiipGroupNote([string]$Sid, [string]$LocalName) {
    if (!$LocalName) {
        $LocalName = (Invoke-CiipCommand {
            Get-CimInstance Win32_Group -Filter "LocalAccount=True AND SID='$Sid'" -ErrorAction Stop
        } -Display "Get-CimInstance Win32_Group -Filter `"LocalAccount=True AND SID='$Sid'`" -ErrorAction Stop" -Fields Name,SID).Name
    }
    if (!$LocalName -or $LocalName -match '^[/-]|[\r\n"]') { throw '그룹 이름 확인 불가' }
    $lines = @(Invoke-CiipCommand { net.exe localgroup $LocalName } -Native `
        -Display "net.exe localgroup $(ConvertTo-CiipArgument $LocalName)")
    if ($LASTEXITCODE -ne 0) { throw '그룹 조회 실패' }
    $started = $false
    $finished = $false
    $names = @()
    $sids = @()
    foreach ($line in $lines) {
        if (!$started) { if ($line -match '^-{3,}\s*$') { $started = $true }; continue }
        if (!$line.Trim() -or $line.Trim() -match '^(The command completed successfully|명령을 잘 실행했습니다|명령이 성공적으로 완료되었습니다)\.?$') {
            $finished = $true
            break
        }
        if ($line.Trim() -match '^\*?S-1-[0-9-]+$') { $sids += $line.Trim() }
        else { $names += $line.Trim() }
    }
    if (!$finished) { throw '구성원 구간 확인 불가' }
    "`n- 참고 $LocalName 직접 구성원: $(if ($names) { $names -join ', ' } else { '없음' })`n- 참고 이름 미확인 SID: $(if ($sids) { $sids -join ', ' } else { '표시 없음' }) (누락 여부 확인 불가)"
}

function Get-CiipFolderNote([string]$Folder, [switch]$EveryoneOnly) {
    try {
        if ($Folder -notmatch '^[a-z]:\\') { throw '로컬 경로 확인 불가' }
        $entries = @(Invoke-CiipCommand {
            $security = Get-Acl -LiteralPath $Folder -ErrorAction Stop
            $rules = $security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
            if ($null -eq $rules) { throw '권한 확인 불가' }
            foreach ($ace in $rules) {
                $sid = [string]$ace.IdentityReference.Value
                if (!$sid) { throw 'SID 확인 불가' }
                if ($sid -eq 'S-1-1-0' -or (!$EveryoneOnly -and (
                    $sid -in 'S-1-5-11','S-1-5-32-545','S-1-5-7','S-1-5-32-546' -or
                    $sid -match '\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-513\z'))) {
                    [pscustomobject]@{ SID=$sid; Type=[string]$ace.AccessControlType; Rights=[string]$ace.FileSystemRights; Propagation=[string]$ace.PropagationFlags }
                }
            }
        } -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $Folder) -ErrorAction Stop | GetAccessRules (광범위한 SID만)" -Fields SID,Type,Rights,Propagation)
        $text = if ($entries.Count) {
            ($entries | ForEach-Object { "$($_.SID) $($_.Type) $($_.Rights) $($_.Propagation)" }) -join ', '
        } else { '해당 ACE 없음' }
    } catch { $text = '확인 불가' }
    $scopeLabel = if ($EveryoneOnly) { 'Everyone' } else { 'Everyone, Authenticated Users, Users, Anonymous, Guests, Domain Users(RID 513)' }
    "`n- 참고 NTFS [$Folder]: $text (대상: $scopeLabel)"
}

function Test-CiipTimePeers([string]$Peers) {
    # Validate every local peer before returning any part of the list to the log.
    if (!$Peers.Trim() -or $Peers -match '[^a-zA-Z0-9.,: \t-]') { return $false }
    foreach ($peer in ($Peers.Trim() -split '[ \t]+')) {
        if ($peer -notmatch '\A([^,]+)(?:,0x0*[0-9a-f])?\z') { return $false }
        $address = $Matches[1]
        if ($address -match ':' -or $address -match '\A[0-9.]+\z') {
            if ($address -notmatch ':' -and $address -notmatch '\A[0-9]{1,3}(\.[0-9]{1,3}){3}\z') { return $false }
            $ip = $null
            if (![Net.IPAddress]::TryParse($address, [ref]$ip)) { return $false }
        } else {
            if ($address.Length -gt 254) { return $false }
            foreach ($label in (($address -replace '\.\z','') -split '\.')) {
                if ($label -notmatch '\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z') { return $false }
            }
        }
    }
    return $true
}

function Get-CiipRegistryNote([string]$Path, [string[]]$Names, [string]$Label) {
    try {
        $data = Invoke-CiipCommand {
            $item = Get-Item -LiteralPath $Path -ErrorAction Stop
            $values = [ordered]@{}
            foreach ($field in $Names) {
                $v = $item.GetValue($field, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $v) { $values[$field] = '없음' }
                elseif ($field -eq 'Type') {
                    $values[$field] = if ($v -is [string] -and $v -in 'NTP','NT5DS','AllSync','NoSync') { $v } else { '확인 불가' }
                }
                elseif ($field -eq 'NtpServer') {
                    $values[$field] = if ($v -is [string] -and (Test-CiipTimePeers $v)) { $v } else { '확인 불가' }
                }
                elseif ($field -eq 'Persistent') {
                    $values[$field] = if ($v -is [int] -and $v -in 0,1) { $v } else { '확인 불가' }
                }
                elseif ($v -is [int] -or $v -is [long]) { $values[$field] = $v }
                elseif ($field -in 'LegalNoticeText','LegalNoticeCaption' -and ($v -is [string] -or $v -is [string[]])) {
                    $values[$field] = Format-CiipNoteText ($v -join "`n")
                } else { $values[$field] = '확인 불가' }
            }
            [pscustomobject]$values
        } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop | GetValue ($($Names -join ', '), DoNotExpandEnvironmentNames)" -Fields $Names
        $text = ($Names | ForEach-Object { "$_=$($data.$_)" }) -join ', '
    } catch [System.Management.Automation.ItemNotFoundException] { $text = '키 없음' }
    catch { $text = '확인 불가' }
    "`n- 참고 ${Label}: $text"
}

function Get-CiipZoneNote([string]$Field) {
    $zoneRoot = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\DNS Server\Zones'
    $localZones = @(Invoke-CiipCommand { Get-ChildItem -LiteralPath $zoneRoot -ErrorAction Stop } `
        -Display "Get-ChildItem -LiteralPath '$zoneRoot' -ErrorAction Stop" -Fields Name)
    "`n- 참고 DNS 레지스트리: 기본 인스턴스의 파일 기반 주 영역 저장값 (AD·정책·실제 적용 여부 미확인)"
    if (!$localZones.Count) { "`n- 참고 DNS 영역 키: 없음" }
    foreach ($zoneKey in $localZones) {
        $zoneLabel = ([string]$zoneKey.Name -split '\\')[-1]
        if ($zoneLabel -notmatch '^[\w.-]+$') { "`n- 참고 영역 이름: 확인 불가"; continue }
        try {
            $scopeData = Invoke-CiipCommand {
                [pscustomobject]@{
                    Type = $zoneKey.GetValue('Type')
                    FileBacked = [bool]$zoneKey.GetValue('DatabaseFile')
                    DsIntegrated = $zoneKey.GetValue('DsIntegrated')
                }
            } -Display "GetValue (Type, DatabaseFile 존재 여부, DsIntegrated) [$zoneLabel]" -Fields Type,FileBacked,DsIntegrated
            if ($scopeData.Type -ne 1 -or !$scopeData.FileBacked -or $scopeData.DsIntegrated) {
                "`n- 참고 DNS $($zoneLabel): 파일 기반 주 영역 확인 불가"
                continue
            }
            Get-CiipRegistryNote "$zoneRoot\$zoneLabel" $Field "DNS $zoneLabel"
        } catch { "`n- 참고 DNS $($zoneLabel): 확인 불가" }
    }
}

function Get-CiipAlyacNote([string]$Field) {
    foreach ($base in 'HKLM:\SOFTWARE\ESTsoft\ALYac','HKLM:\SOFTWARE\WOW6432Node\ESTsoft\ALYac') {
        try {
            $rows = @(Invoke-CiipCommand {
                $root = Get-Item -LiteralPath $base -ErrorAction Stop
                $branches = @(Get-ChildItem -LiteralPath $base -ErrorAction Stop)
                foreach ($key in (@($root) + $branches)) {
                    $v = $key.GetValue($Field, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($null -eq $v) { continue }
                    $shown = '확인 불가'
                    if ($Field -eq 'dbUpdateDate' -and [string]$v -match '^\d{4}[-./]?\d{2}[-./]?\d{2}([ T]?\d{2}:?\d{2}(:?\d{2})?)?$') { $shown = [string]$v }
                    if ($Field -eq 'realtimeMonitorUse' -and [string]$v -match '^[01]$') { $shown = [string]$v }
                    [pscustomobject]@{ Key=$key.Name; Field=$Field; Value=$shown }
                }
            } -Display "Get-Item 및 Get-ChildItem -LiteralPath '$base' -ErrorAction Stop | GetValue('$Field')" -Fields Key,Field,Value)
            if (!$rows.Count) { "`n- 참고 $base $($Field): 없음" }
            foreach ($row in $rows) { "`n- 참고 $($row.Key) $($Field) 저장값: $($row.Value)" }
        } catch [System.Management.Automation.ItemNotFoundException] { "`n- 참고 $base $($Field): 키 없음" }
        catch { "`n- 참고 $base $($Field): 확인 불가" }
    }
}
