# Read-only supplementary observations. A failed lookup affects only its own line.
function Format-IisReference([string]$Label, [scriptblock]$Read) {
    try {
        $rows = @(Invoke-Command -ScriptBlock $Read)
        if (!$rows.Count) { return "- 참고 ${Label}: 없음" }
        if ($rows.Count -gt 20) { "- 참고 ${Label}: $($rows.Count)건 (앞 20건만 표시, 전체는 원본 출력)" }
        foreach ($row in ($rows | Select-Object -First 20)) {
            "- 참고 ${Label}: $(if ($null -eq $row) {'확인 불가'} else {[string]$row})"
        }
    } catch { "- 참고 ${Label}: 확인 불가" }
}

function Read-IisReferenceProperty($Section, $Field, $Site) {
    $params = @{PSPath='MACHINE/WEBROOT/APPHOST'; Filter="system.webServer/$Section"; Name=$Field; ErrorAction='Stop'}
    $display = "Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter '$($params.Filter)' -Name '$Field'"
    if ($Site) {
        $params.Location = $Site
        $display += " -Location $(ConvertTo-CiipArgument $Site)"
    }
    Format-IisReference "$(if ($Site) {$Site} else {'서버 기본'}) $Section $Field" {
        $prop = Invoke-CiipCommand { Get-WebConfigurationProperty @params } -Display "$display -ErrorAction Stop" -Fields Value
        if ($null -eq $prop) { throw 'Missing property' }
        if ($prop.PSObject.Properties['Value']) { $prop.Value } else { $prop }
    }
}

function Read-IisLocalReference($Path, $Kind) {
    Format-IisReference "$Kind $Path" {
        if (!$Path -or $Path -match '^[\\/]{2}' -or ![IO.Path]::IsPathRooted($Path)) { throw 'Local path required' }
        if ($Path -match '^[A-Za-z]:' -and [IO.DriveInfo]::new($Path.Substring(0,3)).DriveType -eq 'Network') { throw 'Network drive' }
        $quoted = ConvertTo-CiipArgument $Path
        $present = Invoke-CiipCommand { Test-Path -LiteralPath $Path -ErrorAction Stop } -Display "Test-Path -LiteralPath $quoted -ErrorAction Stop"
        if (!$present) { return }
        switch ($Kind) {
            '폴더' { '있음' }
            'ACL' {
                '있음'
                $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $Path -ErrorAction Stop } -Display "Get-Acl -LiteralPath $quoted -ErrorAction Stop"
                foreach ($ace in $acl.Access) { "$($ace.IdentityReference) $($ace.AccessControlType) $($ace.FileSystemRights)" }
            }
            '바로가기' {
                $detail = Invoke-CiipCommand { Get-Item -LiteralPath $Path -Force -ErrorAction Stop } -Display "Get-Item -LiteralPath $quoted -Force -ErrorAction Stop" -Fields FullName,LastWriteTime,Length
                "$($detail.LastWriteTime) $($detail.Length) bytes"
            }
            default {
                $pattern = if ($Kind -eq 'applicationHost.config') { '<(?:user|add)\s+[^>]*\bname\s*=' } else { '<(?:httpErrors|customErrors)\b' }
                Invoke-CiipCommand {
                    $xml = [xml]::new()
                    $xml.XmlResolver = $null
                    $settings = [Xml.XmlReaderSettings]::new()
                    $settings.DtdProcessing = 'Prohibit'
                    $reader = [Xml.XmlReader]::Create($Path,$settings)
                    try { $xml.Load($reader) } finally { $reader.Dispose() }
                    foreach ($element in $xml.SelectNodes('//*')) {
                        if ($element.LocalName -notin 'user','add','httpErrors','customErrors') { continue }
                        if ($Kind -eq 'applicationHost.config') {
                            # 상위 요소를 출력할 때 하위 요소도 함께 나온다.
                            $printed = $element.SelectNodes("ancestor::*[(local-name()='user' or local-name()='add') and @name]")
                            if ($element.LocalName -in 'user','add' -and $element.HasAttribute('name') -and $printed.Count -eq 0) {
                                $element.OuterXml
                            }
                            continue
                        }
                        $node = $element.CloneNode($false)
                        if ($node.OuterXml -notmatch $pattern) { continue }
                        $node.OuterXml
                        if ($element.LocalName -in 'httpErrors','customErrors') {
                            foreach ($child in $element.SelectNodes('*')) { "  $($child.OuterXml)" }
                        }
                    }
                } -Display "XmlReader $quoted (DTD 금지), 선택한 요소 $pattern"
            }
        }
    }
}

function Read-IisHandlerReference($Id,$Location) {
    Format-IisReference "$Location 처리기 속성" {
        $params = @{PSPath='MACHINE/WEBROOT/APPHOST'; Filter='system.webServer/handlers'; ErrorAction='Stop'}
        if ($Location) { $params.Location=$Location }
        Invoke-CiipCommand {
            $section = Get-WebConfiguration @params
            if ($null -eq $section) { throw 'Missing handlers' }
            foreach ($h in $section.Collection) {
                if ($Id -eq 'WEB-13' -and $h.path -notmatch '\.asax?(\s*,|$)') { continue }
                if ($Id -eq 'WEB-19' -and "$($h.path) $($h.modules) $($h.scriptProcessor)" -notmatch '\.shtm|\.stm|ssi|ssinc|serversideinclude') { continue }
                "name=$($h.name) path=$($h.path) verb=$($h.verb) scriptProcessor=$($h.scriptProcessor) preCondition=$($h.preCondition) requireAccess=$($h.requireAccess) resourceType=$($h.resourceType)"
            }
        } -Display "Get-WebConfiguration -PSPath MACHINE/WEBROOT/APPHOST -Filter system.webServer/handlers $(if ($Location) { '-Location ' + (ConvertTo-CiipArgument $Location) }) -ErrorAction Stop | $Id 처리기 속성"
    }
}

function Get-IisReferenceNotes([string]$Id, $KnownSites, $KnownPaths) {
    $lines = @(
        switch ($Id) {
            { $_ -in 'WEB-01','WEB-02' } {
                Read-IisLocalReference ([IO.Path]::Combine([string]$env:SystemRoot,'System32','inetsrv','config','applicationHost.config')) 'applicationHost.config'
            }
            'WEB-04' {
                Read-IisReferenceProperty directoryBrowse enabled
                Read-IisReferenceProperty directoryBrowse showFlags
            }
            'WEB-05' {
                Read-IisReferenceProperty security/isapiCgiRestriction notListedCgisAllowed
                Read-IisReferenceProperty security/isapiCgiRestriction notListedIsapisAllowed
            }
            'WEB-06' { Read-IisReferenceProperty asp enableParentPaths }
            'WEB-08' {
                Read-IisReferenceProperty security/requestFiltering/requestLimits maxAllowedContentLength
                Read-IisReferenceProperty asp/limits maxRequestEntityAllowed
                Read-IisReferenceProperty asp/limits bufferingLimit
            }
            'WEB-12' {
                foreach ($line in $KnownPaths) {
                    if ($line -match '^- 바로가기 파일 경로: (.+)$') { Read-IisLocalReference $Matches[1] '바로가기' }
                }
            }
            { $_ -in 'WEB-20','WEB-21' } {
                Format-IisReference 'SSL 인증서 바인딩' {
                    $certs = Invoke-CiipCommand { netsh.exe http show sslcert } -Native
                    if ($LASTEXITCODE) { throw 'netsh' }
                    $certs
                }
            }
            'WEB-25' {
                "- 참고 점검 시작 시각: $script:TIMESTAMP"
                Format-IisReference 'Windows' {
                    $sys = Invoke-CiipCommand { Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } -Fields Caption,OSArchitecture
                    if (!$sys.Caption) { throw 'Missing OS' }
                    "$($sys.Caption) $($sys.OSArchitecture)"
                }
                Format-IisReference 'FTPSVC' {
                    try {
                        $ftp = Invoke-CiipCommand { Get-Service -Name FTPSVC -ErrorAction Stop } -Fields Name,Status,StartType
                        "$($ftp.Status) $($ftp.StartType)"
                    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoServiceFoundForGivenName*') { throw } }
                }
            }
            'WEB-26' {
                Read-IisLocalReference 'C:\inetpub\logs\LogFiles' ACL
                Read-IisLocalReference 'C:\Windows\System32\LogFiles' '폴더'
            }
        }
        if ($Id -in 'WEB-04','WEB-06','WEB-08','WEB-12','WEB-13','WEB-14','WEB-16','WEB-19','WEB-21','WEB-22','WEB-24') {
            try {
                if ($null -eq $KnownSites -or $Id -eq 'WEB-24') {
                    $KnownSites = @(Invoke-CiipCommand { Get-Website -ErrorAction Stop } -Fields Name,Id,State,PhysicalPath)
                }
                if ($Id -in 'WEB-04','WEB-06','WEB-08','WEB-12','WEB-14') {
                    Format-IisReference '사이트' {
                        $info = Invoke-CiipCommand {
                            foreach ($s in $KnownSites) {
                                "$($s.Name) ID=$(if ($null -eq $s.Id) {'확인 불가'} else {$s.Id}) State=$(if ($s.State) {$s.State} else {'확인 불가'})"
                            }
                        } -Display '$sites | Select-Object Name,Id,State'
                        $info
                    }
                }
                if ($Id -eq 'WEB-12') {
                    Format-IisReference '사이트 구성' {
                        Invoke-CiipCommand {
                            foreach ($s in $KnownSites) {
                                "$($s.Name) serverAutoStart=$($s.ServerAutoStart)"
                                foreach ($binding in $s.Bindings) { "$($s.Name) $($binding.BindingInformation) sslFlags=$($binding.SslFlags)" }
                                foreach ($app in $s.Applications) {
                                    foreach ($dir in $app.VirtualDirectories) { "$($s.Name)$($app.Path) $($dir.Path) userName=$($dir.UserName)" }
                                }
                            }
                        } -Display '$sites ServerAutoStart, Bindings.SslFlags, Applications.VirtualDirectories.UserName'
                    }
                }
                if (!$KnownSites) { '- 참고 사이트 목록: 없음' }
                foreach ($s in $KnownSites) {
                    $n = [string]$s.Name
                    if (!$n) { continue }
                    switch ($Id) {
                        'WEB-04' { Read-IisReferenceProperty directoryBrowse showFlags $n }
                        { $_ -in 'WEB-13','WEB-19' } {
                            Read-IisHandlerReference $Id $n
                            foreach ($app in $s.Applications) {
                                if ($app.Path -and $app.Path -ne '/') { Read-IisHandlerReference $Id "$n$($app.Path)" }
                            }
                        }
                        { $_ -in 'WEB-16','WEB-22','WEB-24' } {
                            $dir = [Environment]::ExpandEnvironmentVariables([string]$s.PhysicalPath)
                            if (!$dir) { "- 참고 [$n] 홈 경로: 확인 불가"; continue }
                            "- 참고 [$n] 홈 경로: $dir"
                            if ($Id -eq 'WEB-24') { Read-IisLocalReference $dir ACL }
                            else { Read-IisLocalReference ([IO.Path]::Combine($dir,'web.config')) web.config }
                        }
                        'WEB-21' {
                            Read-IisReferenceProperty httpRedirect enabled $n
                            Read-IisReferenceProperty httpRedirect destination $n
                        }
                    }
                }
            } catch { '- 참고 사이트 정보: 확인 불가' }
        }
    )
    if ($lines.Count) { return ([Environment]::NewLine + ($lines -join [Environment]::NewLine)) }
}
