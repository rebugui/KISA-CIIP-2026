# Report-only lookups. Return text to the caller after the inspection has completed.
function Format-CiipNoteText([string]$Text) {
    return Format-CiipValue ($Text -replace '[\r\n]+', ' ')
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

function Get-CiipRegistryNote([string]$Path, [string[]]$Names, [string]$Label) {
    try {
        $data = Invoke-CiipCommand {
            $item = Get-Item -LiteralPath $Path -ErrorAction Stop
            $values = [ordered]@{}
            foreach ($field in $Names) {
                $v = $item.GetValue($field, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -eq $v) { $values[$field] = '없음' }
                elseif ($v -is [int] -or $v -is [long]) { $values[$field] = $v }
                elseif ($v -is [byte[]]) { $values[$field] = [BitConverter]::ToString($v) }
                else { $values[$field] = $v -join "`n" }
            }
            [pscustomobject]$values
        } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop | GetValue ($($Names -join ', '), DoNotExpandEnvironmentNames)" -Fields $Names
        $text = ($Names | ForEach-Object { "$_=$(Format-CiipNoteText ([string]$data.$_))" }) -join ', '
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
                    DatabaseFile = [string]$zoneKey.GetValue('DatabaseFile')
                    DsIntegrated = $zoneKey.GetValue('DsIntegrated')
                }
            } -Display "GetValue (Type, DatabaseFile, DsIntegrated) [$zoneLabel]" -Fields Type,DatabaseFile,DsIntegrated
            if ($scopeData.Type -ne 1 -or !$scopeData.DatabaseFile -or $scopeData.DsIntegrated) {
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
                    $shown = "$(Format-CiipValue $v) (예상한 형식 아님)"
                    if ($Field -eq 'dbUpdateDate' -and [string]$v -match '^\d{4}[-./]?\d{2}[-./]?\d{2}([ T]?\d{2}:?\d{2}(:?\d{2})?)?$') { $shown = [string]$v }
                    if ($Field -eq 'realtimeMonitorUse' -and [string]$v -match '^[01]$') { $shown = [string]$v }
                    [pscustomobject]@{ Key=$key.Name; Field=$Field; Value=$shown }
                }
            } -Display "Get-Item 및 Get-ChildItem -LiteralPath '$base' -ErrorAction Stop | GetValue('$Field')" -Fields Key,Field,Value)
            if (!$rows.Count) { "`n- 참고 $base $($Field): 없음" }
            foreach ($row in $rows) { "`n- 참고 $($row.Key) $($Field) 저장값: $(Format-CiipNoteText $row.Value)" }
        } catch [System.Management.Automation.ItemNotFoundException] { "`n- 참고 $base $($Field): 키 없음" }
        catch { "`n- 참고 $base $($Field): 확인 불가" }
    }
}

# Only append these observations after the check has computed all three decision fields.
function Get-CiipExtraLines([string]$Label, [scriptblock]$Read, [switch]$MissingIsEmpty) {
    try {
        $extraRows = @(Invoke-Command -ScriptBlock $Read | Where-Object { $null -ne $_ -and ([string]$_).Trim() })
        if (!$extraRows.Count) { return "- 참고 ${Label}: 없음" }
        if ($extraRows.Count -gt 20) { "- 참고 ${Label}: $($extraRows.Count)건 (앞 20건만 표시, 전체는 원본 출력)" }
        foreach ($extraLine in ($extraRows | Select-Object -First 20)) {
            "- 참고 ${Label}: $(([string]$extraLine) -replace '[\r\n]+',' ')"
        }
    } catch [System.Management.Automation.ItemNotFoundException] {
        if ($MissingIsEmpty) { "- 참고 ${Label}: 없음" }
        else { "- 참고 ${Label}: 확인 불가" }
    }
    catch { "- 참고 ${Label}: 확인 불가" }
}

function Get-CiipExtraRegistry([string]$Location, [string[]]$Fields, [switch]$Children) {
    $desc = if ($Fields) { $Fields -join ', ' } else { '전체 값' }
    Get-CiipExtraLines "$Location $desc" -MissingIsEmpty {
        $display = "Get-Item -LiteralPath $(ConvertTo-CiipArgument $Location) -ErrorAction Stop | GetValue ($desc, DoNotExpandEnvironmentNames)"
        if ($Children) { $display += ' 및 GetSubKeyNames()' }
        Invoke-CiipCommand {
            $reg = Get-Item -LiteralPath $Location -ErrorAction Stop
            if (!$reg) { throw 'No registry provider' }
            if ($Children) { foreach ($branch in $reg.GetSubKeyNames()) { "하위 키 $branch" } }
            $keys = $Fields
            if (!$keys) { $keys = @($reg.GetValueNames()) }
            foreach ($field in $keys) {
                $title = if ($field) { Format-CiipNoteText $field } else { '(기본값)' }
                try {
                    $rawValue = $reg.GetValue($field,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($null -eq $rawValue) { "$title=없음" }
                    elseif ($rawValue -is [byte[]]) { "$title=$([BitConverter]::ToString($rawValue))" }
                    else { "$title=$(Format-CiipNoteText ($rawValue -join ', '))" }
                } catch { "$title=확인 불가" }
            }
        } -Display $display
    }
}

function Get-CiipExtraNative([string]$Label,[string]$Tool,[string[]]$Options,[string]$Exclude) {
    Get-CiipExtraLines $Label {
        $shown = (@($Tool) + @($Options | ForEach-Object { ConvertTo-CiipArgument $_ })) -join ' '
        $nativeRows = @(Invoke-CiipCommand { switch ($Tool) {
                'net.exe' { net.exe @Options }
                'systeminfo.exe' { systeminfo.exe @Options }
                'cmd.exe' { cmd.exe @Options }
                'ipconfig.exe' { ipconfig.exe @Options }
                'netstat.exe' { netstat.exe @Options }
                'tasklist.exe' { tasklist.exe @Options }
                default { throw 'Unsupported local command' }
            } } -Display $shown -Native)
        if ($LASTEXITCODE -ne 0) { throw 'Native lookup failed' }
        foreach ($row in $nativeRows) { if (!$Exclude -or $row -notmatch $Exclude) { $row } }
    }
}

function Get-CiipExtraEnvironment {
    Get-CiipExtraLines '환경 변수' {
        Invoke-CiipCommand {
            foreach ($pair in (Get-ChildItem Env: -ErrorAction Stop | Sort-Object Name)) {
                "$(Format-CiipNoteText $pair.Name)=$(Format-CiipNoteText ([string]$pair.Value))"
            }
        } -Display 'Get-ChildItem Env: | Sort-Object Name'
    }
}

function Get-CiipExtraSecurity {
    Get-CiipExtraLines '보안 정책과 사용자 권한 할당' {
        if (!$script:CiipWorkspace.Path) { throw 'No workspace' }
        $inf = Join-Path $script:CiipWorkspace.Path ('rights-'+[guid]::NewGuid()+'.inf')
        $null = Invoke-CiipCommand { secedit.exe /export /mergedpolicy /areas USER_RIGHTS SECURITYPOLICY /cfg $inf /log "$inf.log" /quiet } -Native `
            -Display "secedit.exe /export /mergedpolicy /areas USER_RIGHTS SECURITYPOLICY /cfg $(ConvertTo-CiipArgument $inf) /log $(ConvertTo-CiipArgument "$inf.log") /quiet"
        if ($LASTEXITCODE -ne 0) { throw 'Export failed' }
        Invoke-CiipCommand { Get-Content -LiteralPath $inf -ErrorAction Stop | ForEach-Object { Format-CiipNoteText $_ } } `
            -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $inf) -ErrorAction Stop | Format-CiipNoteText"
    }
}

function Get-CiipExtraAv([switch]$Server) {
    $pattern = 'v3|ahnlab|alyac|알약|WinDefend|Defender Antivirus'
    if ($Server) {
        $pattern += '|kaspersky|norton|bitdefender|turbo|avast'
        Get-CiipExtraLines '백신 프로세스' {
            $avRows = Invoke-CiipCommand { Get-Process -ErrorAction Stop | Where-Object { $_.ProcessName -match $pattern } } `
                -Display "Get-Process -ErrorAction Stop | Where-Object ProcessName -Match '$pattern'" -Fields ProcessName,Id,SessionId,WorkingSet64
            foreach ($av in $avRows) { "$($av.ProcessName) PID=$($av.Id) SessionId=$($av.SessionId) WorkingSet64=$($av.WorkingSet64)" }
        }
    }
    Get-CiipExtraLines '백신 서비스' {
        $avRows = Invoke-CiipCommand {
            Get-Service -ErrorAction Stop | Where-Object { "$($_.Name) $($_.DisplayName)" -match $pattern }
        } -Display "Get-Service -ErrorAction Stop | Where-Object Name 또는 DisplayName -Match '$pattern'" -Fields Name,DisplayName,Status,StartType
        foreach ($av in $avRows) { "$($av.Name) $($av.DisplayName) 서비스 상태 $($av.Status) StartType=$($av.StartType)" }
    }
}

function Get-CiipPcSupplement([string]$Control) {
    switch ($Control) {
        'PC-01' {
            Get-CiipExtraLines '현재 사용자' {
                $who = Invoke-CiipCommand { [Environment]::UserName }
                if (!$who -or $who -match '^[/-]|[\r\n"]') { throw 'Invalid local name' }
                "계정 이름=$who"
                $detail = @(Invoke-CiipCommand {
                    net.exe user $who
                    if ($LASTEXITCODE) { throw 'net user failed' }
                } -Display "net.exe user $(ConvertTo-CiipArgument $who)")
                $needed = @($detail | Where-Object { $_ -match '^\s*(Password required|암호 필요|암호가 필요|암호 사용 여부)' })
                if (!$needed.Count) { '암호 필요 여부 확인 불가' } else { $needed }
            }
            Get-CiipExtraSecurity
        }
        'PC-03' { Get-CiipExtraRegistry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' }
        'PC-04' {
            Get-CiipExtraRegistry 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' AutoShareServer
            Get-CiipExtraLines '공유 설명' {
                if ($null -eq $shares) { throw 'No share inventory' }
                Invoke-CiipCommand {
                    foreach ($share in $shares) {
                        "$($share.Name) Remark=$(if ($share.PSObject.Properties['Description']) { Format-CiipValue $share.Description } else { '확인 불가' })"
                    }
                } -Display '$shares | Select-Object Name,Description'
            }
        }
        'PC-06' {
            Get-CiipExtraNative '세션·메모리' tasklist.exe @('/FO','CSV')
            Get-CiipExtraRegistry 'HKLM:\SOFTWARE\Policies\Microsoft' -Children
        }
        'PC-07' {
            Get-CiipExtraAcl 'C:\'
            Get-CiipExtraLines '볼륨 이름' {
                if ($null -eq $volumes) { throw 'No volume inventory' }
                Invoke-CiipCommand {
                    foreach ($vol in $volumes) {
                        "$($vol.DriveLetter) $($vol.Path) FileSystemLabel=$(if ($vol.PSObject.Properties['FileSystemLabel']) {Format-CiipValue $vol.FileSystemLabel} else {'확인 불가'})"
                    }
                } -Display '$volumes | Select-Object DriveLetter,Path,FileSystemLabel'
            }
        }
        'PC-10' {
            Get-CiipExtraLines '자동 업데이트 NoAutoUpdate' {
                if ($null -eq $auOptions -or $auErrors) { throw 'No local Windows Update key' }
                Invoke-CiipCommand { $auOptions.NoAutoUpdate }
            }
            Get-CiipExtraLines 'UsoSvc 시작 유형' {
                $svc = Invoke-CiipCommand { Get-Service -Name UsoSvc -ErrorAction Stop } -Fields Name,StartType
                if ($null -eq $svc.StartType) { throw 'No startup type' }
                $svc.StartType
            }
            Get-CiipExtraLines '핫픽스 (11번째 이후)' {
                if ($null -eq $ciipAllHotfixes -or $hotfixErrors.Count) { throw 'Hotfix inventory unavailable' }
                $more = Invoke-CiipCommand { $ciipAllHotfixes | Select-Object -Skip 10 } -Fields HotFixID,Description,InstalledOn
                foreach ($fix in $more) { "$($fix.HotFixID) $($fix.Description) $(Format-CiipValue $fix.InstalledOn)" }
            }
            Get-CiipExtraLines 'ReportingEvents.log 마지막 200행' -MissingIsEmpty {
                Invoke-CiipCommand {
                    Get-Content -LiteralPath 'C:\Windows\SoftwareDistribution\ReportingEvents.log' -Tail 200 -ErrorAction Stop |
                        ForEach-Object { Format-CiipNoteText $_ }
                }
            }
        }
        'PC-11' {
            Get-CiipExtraLines 'ProductName' {
                if (!$currentVersion -or $versionErrors) { throw 'No version' }
                Invoke-CiipCommand { $currentVersion.ProductName }
            }
            Get-CiipExtraNative '시스템 정보' systeminfo.exe
            Get-CiipExtraEnvironment
        }
        'PC-13' { Get-CiipExtraAv }
        'PC-14' {
            Get-CiipExtraAv
            Get-CiipExtraRegistry 'HKLM:\SOFTWARE\Ahnlab\ASPack\9.0\Option\SCHDLSCN'
            if ($enabled) {
                Get-CiipExtraLines '보안 센터 등록 백신' {
                    $registered = Invoke-CiipCommand { Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop } -Fields displayName,instanceGuid,productState
                    foreach ($av in $registered) { "$($av.displayName) productState=$($av.productState)" }
                }
            }
        }
        'PC-15' {
            $policyRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy'
            Get-CiipExtraRegistry "$policyRoot\StandardProfile"
            Get-CiipExtraRegistry "$policyRoot\StandardProfile\GloballyOpenPorts\List"
            foreach ($profileName in 'DomainProfile','PublicProfile') {
                Get-CiipExtraRegistry "$policyRoot\$profileName" EnableFirewall
            }
            Get-CiipExtraNative '인터페이스' ipconfig.exe @('/all')
            Get-CiipExtraNative '로컬 연결 (TIME_WAIT 제외)' netstat.exe @('-an') 'TIME_WAIT'
        }
        'PC-18' {
            Get-CiipExtraRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            Get-CiipExtraNative '실행 서비스' net.exe @('start')
        }
    }
}

function Get-CiipExtraAcl([string]$Folder) {
    Get-CiipExtraLines "NTFS $Folder" {
        if ($Folder -notmatch '^[a-z]:\\' -or [IO.DriveInfo]::new($Folder.Substring(0,3)).DriveType -eq 'Network') { throw 'Local directory required' }
        $rights = Invoke-CiipCommand { Get-Acl -LiteralPath $Folder -ErrorAction Stop } `
            -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $Folder) -ErrorAction Stop"
        if (!$rights) { throw 'Missing ACL' }
        "소유자 $($rights.Owner)"
        foreach ($ace in $rights.Access) { "$($ace.IdentityReference) $($ace.AccessControlType) $($ace.FileSystemRights)" }
    }
}

function Get-CiipFtpSupplement([string]$Control) {
    $ftpServices = $null
    try {
        if ($Control -eq 'W-23' -and $null -ne $services) { $ftpServices = $services }
        else { $ftpServices = @(Invoke-CiipCommand {
            Get-Service -ErrorAction Stop | Where-Object { $_.Name -match 'ftp' -or $_.DisplayName -match 'ftp' }
        } -Fields Name,DisplayName,Status) }
    } catch { '- 참고 FTP 서비스: 확인 불가' }
    $live = @($ftpServices | Where-Object { $_.Status -eq 'Running' })
    if ($Control -eq 'W-21' -and $null -ne $ftpServices) {
        Get-CiipExtraLines '실행 중인 FTP 서비스' {
            foreach ($svc in $live) { "$($svc.Name) $($svc.DisplayName)" }
        }
    }
    if (!$live.Count -and $Control -ne 'W-21' -and $null -ne $ftpServices) { '- 참고 실행 중인 FTP 서비스: 없음' }
    if ('MSFTPSVC' -in $live.Name) {
        Get-CiipExtraLines 'IIS 6 FTP 사이트' {
            $oldSites = Invoke-CiipCommand { Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsFtpServerSetting -ErrorAction Stop } -Fields Name,ServerComment,ServerState,AllowAnonymous
            foreach ($oldSite in $oldSites) {
                $legacyId = $oldSite.Name
                if ($legacyId -notmatch '^MSFTPSVC/[0-9]+$') { continue }
                "$legacyId ServerComment=$(Format-CiipValue $oldSite.ServerComment) ServerState=$(Format-CiipValue $oldSite.ServerState)"
                if ($Control -eq 'W-23') { "$legacyId AllowAnonymous=$(Format-CiipValue $oldSite.AllowAnonymous)" }
                if ($Control -eq 'W-24') {
                    $access = Invoke-CiipCommand { ([adsi]"IIS://localhost/$legacyId").IPSecurity.GrantByDefault } `
                        -Display "([adsi]'IIS://localhost/$legacyId').IPSecurity.GrantByDefault"
                    "$legacyId GrantByDefault=$(if ($null -eq $access) {'확인 불가'} else {$access})"
                }
            }
        }
        if ($Control -eq 'W-23') {
            Get-CiipExtraLines 'IIS 6 기본 AllowAnonymous' {
                Invoke-CiipCommand { ([adsi]'IIS://localhost/MSFTPSVC').AllowAnonymous.Value }
            }
        }
        if ($Control -eq 'W-22') {
            try {
                $homes = Invoke-CiipCommand { Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsFtpVirtualDirSetting -ErrorAction Stop } -Fields Name,Path
                foreach ($homeDir in $homes) {
                    if ($homeDir.Name -match '^MSFTPSVC/\d+/ROOT$') {
                        "- 참고 IIS 6 $($homeDir.Name): $($homeDir.Path)"
                        Get-CiipExtraAcl $homeDir.Path
                    }
                }
                if (!$homes) { '- 참고 IIS 6 FTP 홈: 없음' }
            } catch { '- 참고 IIS 6 FTP 홈: 확인 불가' }
        }
    }
    if ('FTPSVC' -notin $live.Name) { return }
    $inventory = $null
    try {
        $dllPath = Join-Path $env:windir 'System32/inetsrv/Microsoft.Web.Administration.dll'
        $null = Invoke-CiipCommand { Add-Type -Path $dllPath -ErrorAction Stop } -Display "Add-Type -Path $(ConvertTo-CiipArgument $dllPath) -ErrorAction Stop"
        $inventory = Invoke-CiipCommand { New-Object -TypeName Microsoft.Web.Administration.ServerManager -ErrorAction Stop } -Fields Version
        $registered = @(Invoke-CiipCommand { $inventory.Sites } -Fields Name,Id,State,Bindings -Nested @{Bindings='Protocol','BindingInformation'})
        if ($Control -eq 'W-23') {
            Get-CiipExtraLines 'siteDefaults 익명 인증' {
                $flag = Invoke-CiipCommand { $inventory.SiteDefaults.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('authentication').GetChildElement('anonymousAuthentication')['enabled'] }
                if ($null -eq $flag) { throw 'No default' }
                $flag
            }
        }
        $countFtp = 0
        foreach ($siteRow in $registered) {
            $bindingsFtp = @($siteRow.Bindings | Where-Object { $_.Protocol -eq 'ftp' })
            if (!$bindingsFtp.Count) { continue }
            $countFtp++
            if ($countFtp -gt 20) { continue }
            $siteTitle = [string]$siteRow.Name
            $siteStatus = '확인 불가'
            try {
                $ftpState = Invoke-CiipCommand { $siteRow.GetChildElement('ftpServer')['state'] }
                if (![string]::IsNullOrWhiteSpace([string]$ftpState)) { $siteStatus = $ftpState }
            } catch {}
            $webState = '확인 불가'
            try { if ($null -ne $siteRow.State) { $webState = $siteRow.State } } catch {}
            "- 참고 FTP [$siteTitle]: ID=$(Format-CiipValue $siteRow.Id) State=$siteStatus SiteState=$webState BindingInformation=$($bindingsFtp.BindingInformation -join ', ')"
            if ($Control -eq 'W-23') {
                Get-CiipExtraLines "$siteTitle 기본·익명 인증" {
                    $authentication = Invoke-CiipCommand { $siteRow.GetChildElement('ftpServer').GetChildElement('security').GetChildElement('authentication') } -Fields ElementTagName
                    $basicFlag = Invoke-CiipCommand { $authentication.GetChildElement('basicAuthentication')['enabled'] }
                    $anonymousName = Invoke-CiipCommand { $authentication.GetChildElement('anonymousAuthentication')['userName'] }
                    "basicAuthentication=$(Format-CiipValue $basicFlag) anonymousAuthentication userName=$(Format-CiipValue $anonymousName)"
                }
            }
            if ($Control -eq 'W-22') {
                try {
                    $apps = Invoke-CiipCommand { $siteRow.Applications } -Fields Path
                    foreach ($appRow in $apps) {
                        $dirs = Invoke-CiipCommand { $appRow.VirtualDirectories } -Fields Path,PhysicalPath
                        foreach ($vdir in $dirs) {
                            $physicalDir = [Environment]::ExpandEnvironmentVariables([string]$vdir.PhysicalPath)
                            "- 참고 [$siteTitle] $($appRow.Path) $($vdir.Path) physicalPath: $physicalDir"
                            Get-CiipExtraAcl $physicalDir
                        }
                    }
                } catch { "- 참고 [$siteTitle] 가상 디렉터리: 확인 불가" }
            }
        }
        if (!$countFtp) { '- 참고 FTP 사이트: 없음' }
        elseif ($countFtp -gt 20) { "- 참고 FTP 사이트: ${countFtp}개 (앞 20개만 표시, 전체는 원본 출력)" }
    } catch { '- 참고 FTP 사이트: 확인 불가' }
    finally { if ($inventory) { try { $inventory.Dispose() } catch {} } }
}

function Get-CiipServerSupplement([string]$Control) {
    $serviceBase = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    $termPolicy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    $rdpLocal = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
    $snmpRoots = @('HKLM:\SOFTWARE\Policies\SNMP\Parameters',"$serviceBase\SNMP\Parameters")
    switch ($Control) {
        { $_ -in 'W-01','W-14' } {
            try {
                Get-CiipExtraLines 'Administrators 직접 구성원' {
                    $localAdmins = Invoke-CiipCommand { Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop } -Fields Name,SID,ObjectClass
                    foreach ($person in $localAdmins) { "$($person.Name) $($person.SID) $($person.ObjectClass)" }
                } | ForEach-Object {
                    if ($_ -match '확인 불가$') { Get-CiipGroupNote 'S-1-5-32-544' }
                    else { $_ }
                }
            } catch { '- 참고 Administrators 직접 구성원: 확인 불가' }
        }
        'W-02' {
            if (!$guest) {
                Get-CiipExtraLines 'RID 501' {
                    $fallback = Invoke-CiipCommand { Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop | Where-Object { $_.SID -match '-501$' } } -Fields Name,SID,Disabled
                    foreach ($record in $fallback) { "$($record.Name) Disabled=$(Format-CiipValue $record.Disabled)" }
                }
            }
        }
        'W-03' {
            Get-CiipExtraNative '로컬 그룹' net.exe @('localgroup')
            foreach ($record in $accounts) {
                $accountName = [string]$record.Name
                if ($accountName -and $accountName -notmatch '^[/-]|[\r\n"]') {
                    Get-CiipExtraNative "로컬 계정 $accountName (마지막 로그온·소속 그룹)" net.exe @('user',$accountName)
                }
            }
        }
        { $_ -in 'W-06','W-09' } {
            Get-CiipExtraLines '로컬 계정 상태·만료·마지막 로그온' {
                if ($Control -eq 'W-06') {
                    if ($null -eq $members) { throw 'Group membership unavailable' }
                    if (!$members.Count) { return }
                }
                $locals = @(Invoke-CiipCommand { Get-LocalUser -ErrorAction Stop } -Fields Name,SID,Enabled,AccountExpires,PasswordExpires,LastLogon)
                if ($Control -eq 'W-06') {
                    foreach ($memberRow in $members) {
                        $matchLocal = @($locals | Where-Object {
                            ($memberRow.SID -and [string]$_.SID -eq [string]$memberRow.SID) -or
                            (!$memberRow.SID -and $memberRow.Name -in $_.Name,"$env:COMPUTERNAME\$($_.Name)")
                        })
                        if (!$matchLocal.Count) { "$($memberRow.Name) 로컬 사용자 정보 확인 불가" }
                    }
                    $locals = @($locals | Where-Object {
                        ($_.SID -and [string]$_.SID -in [string[]]$members.SID) -or
                        $_.Name -in $members.Name -or "$env:COMPUTERNAME\$($_.Name)" -in $members.Name
                    })
                }
                foreach ($person in $locals) {
                    "$($person.Name) Enabled=$(Format-CiipValue $person.Enabled) AccountExpires=$(Format-CiipValue $person.AccountExpires) PasswordExpires=$(Format-CiipValue $person.PasswordExpires) LastLogon=$(Format-CiipValue $person.LastLogon)"
                }
            }
        }
        'W-15' { Get-CiipExtraRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' ForceKeyProtection }
        'W-19' {
            if ($active) { Get-CiipExtraRegistry "$serviceBase\W3SVC\Parameters" @('MajorVersion','MinorVersion','VersionString') }
            Get-CiipExtraLines 'IIS 6 MetaBase.xml' {
                Invoke-CiipCommand {
                    $meta = 'C:\Windows\System32\inetsrv\MetaBase.xml'
                    if (!(Test-Path -LiteralPath $meta -PathType Leaf -ErrorAction Stop)) { return '파일 없음' }
                    Get-Content -LiteralPath $meta -Encoding UTF8 -ErrorAction Stop
                } -Display "Get-Content -LiteralPath 'C:\Windows\System32\inetsrv\MetaBase.xml' -Encoding UTF8 -ErrorAction Stop"
            }
        }
        { $_ -in 'W-21','W-22','W-23','W-24' } {
            if ($Control -eq 'W-23') {
                Get-CiipExtraNative '네트워크 연결·수신 주소' netstat.exe @('-an')
                Get-CiipExtraLines '실행 서비스' {
                    if ($null -eq $services) { throw 'No service list' }
                    foreach ($svc in $services) { "$($svc.Name) $($svc.DisplayName)" }
                }
            }
            Get-CiipFtpSupplement $Control
        }
        'W-26' {
            Get-CiipExtraNative '시스템 정보' systeminfo.exe
            Get-CiipExtraNative 'Windows 버전' cmd.exe @('/d','/c','ver')
            Get-CiipExtraNative '인터페이스' ipconfig.exe @('/all')
            Get-CiipExtraEnvironment
            Get-CiipExtraLines 'OS 이름' {
                if (!$os.Caption) { throw 'OS unavailable' }
                Invoke-CiipCommand { $os.Caption }
            }
            if ($version.Major -eq 5 -and !(($version.Minor -eq 0 -and $sp -ge 4) -or ($version.Minor -eq 2 -and $sp -ge 2))) {
                Get-CiipExtraLines 'MSADC 가상 디렉터리' {
                    $foundDirs = Invoke-CiipCommand {
                        if ($null -eq $dirs) { $dirs = Get-CimInstance -Namespace root/MicrosoftIISv2 -ClassName IIsWebVirtualDirSetting -ErrorAction Stop }
                        $dirs |
                            Where-Object { $_.Name -match '/ROOT/MSADC$' }
                    } -Fields Name,Path,AccessRead,AccessExecute,AccessScript
                    foreach ($vd in $foundDirs) { "$($vd.Name) Path=$($vd.Path) AccessRead=$($vd.AccessRead) AccessExecute=$($vd.AccessExecute) AccessScript=$($vd.AccessScript)" }
                }
                if ($key) { Get-CiipExtraLines 'ADCLaunch 하위 키' { Invoke-CiipCommand { $key.GetSubKeyNames() } } }
                else { Get-CiipExtraRegistry "$serviceBase\W3SVC\Parameters\ADCLaunch" -Children }
            }
        }
        'W-28' {
            if ($tsEnabled -is [int] -and $tsEnabled -eq 1) {
                Get-CiipExtraLines 'MinEncryptionLevel 정책' {
                    if (!$ciipPolicyRead) { throw 'RDP policy unavailable' }
                    Invoke-CiipCommand { $policy.MinEncryptionLevel }
                }
                Get-CiipExtraRegistry $rdpLocal MinEncryptionLevel
            }
        }
        { $_ -in 'W-29','W-30','W-31' } {
            foreach ($snmpRoot in $snmpRoots) {
                Get-CiipExtraRegistry "$snmpRoot\ValidCommunities"
                if ($Control -eq 'W-30') {
                    Get-CiipExtraLines "트랩 커뮤니티와 수신 대상 $snmpRoot" -MissingIsEmpty {
                        Invoke-CiipCommand {
                            foreach ($groupKey in (Get-ChildItem -LiteralPath "$snmpRoot\TrapConfiguration" -ErrorAction Stop)) {
                                foreach ($slotId in $groupKey.GetValueNames()) {
                                    "$(Format-CiipNoteText $groupKey.PSChildName) $(Format-CiipNoteText $slotId)=$(Format-CiipNoteText $groupKey.GetValue($slotId))"
                                }
                            }
                        } -Display "Get-ChildItem -LiteralPath '$snmpRoot\TrapConfiguration' | PSChildName, GetValueNames(), GetValue()"
                    }
                }
            }
            if ($Control -eq 'W-31' -and $source -eq '그룹 정책') { Get-CiipExtraRegistry "$serviceBase\SNMP\Parameters\PermittedManagers" }
        }
        'W-35' {
            foreach ($location in 'HKLM:\SOFTWARE\ODBC','HKLM:\SOFTWARE\WOW6432Node\ODBC') {
                Get-CiipExtraRegistry "$location\ODBC.INI\ODBC Data Sources"
            }
        }
        'W-36' {
            Get-CiipExtraRegistry $termPolicy MaxIdleTime
            Get-CiipExtraRegistry $rdpLocal MaxIdleTime
        }
        'W-37' {
            Get-CiipExtraLines '작업별 다음 실행' {
                $schedule = Invoke-CiipCommand { Get-ScheduledTask -ErrorAction Stop | Get-ScheduledTaskInfo -ErrorAction Stop } -Fields TaskPath,TaskName,NextRunTime
                foreach ($job in $schedule) { "$($job.TaskPath)$($job.TaskName) NextRunTime=$(Format-CiipValue $job.NextRunTime)" }
            }
            Get-CiipExtraLines 'at 예약 작업' {
                Invoke-CiipCommand {
                    foreach ($at in (Get-CimInstance Win32_ScheduledJob -ErrorAction Stop)) {
                        "JobId=$($at.JobId) StartTime=$($at.StartTime) DaysOfWeek=$($at.DaysOfWeek) DaysOfMonth=$($at.DaysOfMonth) Command=$(Format-CiipNoteText $at.Command)"
                    }
                } -Display 'Get-CimInstance Win32_ScheduledJob -ErrorAction Stop | JobId,StartTime,DaysOfWeek,DaysOfMonth,Command'
            }
        }
        'W-42' {
            foreach ($channel in 'Application','Security','System') {
                Get-CiipExtraRegistry "$serviceBase\Eventlog\$channel" @('MaxSize','Retention')
            }
        }
        'W-45' {
            Get-CiipExtraNative '실행 프로세스' tasklist.exe @('/FO','CSV')
            Get-CiipExtraAv -Server
        }
        'W-52' { Get-CiipExtraRegistry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' DefaultUserName }
        'W-63' { Get-CiipExtraRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\Kerberos\Parameters' MaxClockSkew }
    }
}
