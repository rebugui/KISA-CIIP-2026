# SQL Server catalog evidence shared by the PowerShell item checks.
$CiipMssqlLibrary = $PSScriptRoot
$script:CiipReferenceConnected = $false
$script:CiipReferenceTrace = $null
$script:CiipReferenceBlocked = $false
$script:CiipReferenceFailure = '접속 또는 조회 결과 미확인'
$script:CiipMssqlSubmitted = $false
$script:CiipMssqlFailure = $null
$script:CiipMssqlEvidenceRejected = $false
$script:CiipMssqlSources = [Collections.Generic.List[string]]::new()

# Standalone policy callers can load the catalog without a report writer.
function Invoke-CiipMssqlProbe([scriptblock]$Action, [string]$Display, [string[]]$Fields) {
    if ($null -eq $script:CiipCommands) { Invoke-Command -ScriptBlock $Action; return }
    Invoke-CiipCommand $Action -Display $Display -Fields $Fields
}

function Invoke-CiipMssqlSql([string]$Instance, [string]$DbName, [string]$Statement) {
    $display = ''
    if ($null -ne $script:CiipCommands) {
        $display = "Invoke-Sqlcmd -ServerInstance $(ConvertTo-CiipArgument $Instance) -Database $(ConvertTo-CiipArgument $DbName) -Query $(ConvertTo-CiipArgument $Statement) -ConnectionTimeout 0 -ErrorAction Stop"
    }
    try {
    Invoke-CiipMssqlProbe {
        Invoke-Sqlcmd -ServerInstance $Instance -Database $DbName -Query $Statement -ConnectionTimeout 0 -ErrorAction Stop
    } $display
        $script:CiipReferenceConnected = $true
    } catch {
        $script:CiipReferenceBlocked = $true
        if ($_.Exception.PSObject.Properties['Number'] -and $_.Exception.Number -in @(207,208,229,297)) {
            $script:CiipReferenceFailure = '조회 실패'
        } elseif ($_.Exception.Message -match 'Login failed|connection failure|timeout|certificate chain|로그인 실패|연결 실패|인증서 체인') {
            $script:CiipReferenceFailure = '접속 실패'
        }
        throw
    }
}

# Preserve the original command/output pairs across the automatic and interview
# passes, including the D-02 result reused by D-06. Never repeat the SQL for display.
function Save-CiipMssqlTrace($Key, $Offset, $SourceOffset) {
    if (!$CiipMssqlReviewState -or $null -eq $script:CiipCommands) { return }
    if (!$CiipMssqlReviewState.Commands) { $CiipMssqlReviewState.Commands = @{} }
    $CiipMssqlReviewState.Commands[$Key] = @{
        ReferenceConnected = $script:CiipReferenceConnected
        ReferenceBlocked = $script:CiipReferenceBlocked
        ReferenceFailure = $script:CiipReferenceFailure
        Commands = @($script:CiipCommands | Select-Object -Skip $Offset)
        Outputs = @($script:CiipOutputs | Select-Object -Skip $Offset)
        Sources = @($script:CiipMssqlSources | Select-Object -Skip $SourceOffset)
    }
}

function Restore-CiipMssqlTrace($Key) {
    if (!$CiipMssqlReviewState.Commands -or $null -eq $script:CiipCommands) { return }
    $trace = $CiipMssqlReviewState.Commands[$Key]
    if (!$trace) { return }
    if ($trace.ReferenceConnected) { $script:CiipReferenceConnected = $true }
    if ($trace.ReferenceBlocked) {
        $script:CiipReferenceBlocked = $true
        $script:CiipReferenceFailure = $trace.ReferenceFailure
    }
    foreach ($line in $trace.Commands) { $script:CiipCommands.Add($line) }
    foreach ($line in $trace.Outputs) { $script:CiipOutputs.Add($line) }
    foreach ($source in $trace.Sources) { $script:CiipMssqlSources.Add($source) }
}
if (!(Get-Variable -Name CiipMssqlReviewState -ErrorAction SilentlyContinue)) { $CiipMssqlReviewState = $null }

function Get-CiipMssqlEvidenceSql([string]$ItemId) {
    $code = $ItemId.Replace('-', '')
    if ($code -eq 'D06') { $code = 'D02' }
    $source = [IO.File]::ReadAllText((Join-Path $CiipMssqlLibrary 'mssql_catalog.sql')).Replace("`r`n", "`n")
    $header = [regex]::Match($source, '(?ms)^-- BEGIN HEADER\n(.+?)\n-- END HEADER$')
    $body = [regex]::Match($source, "(?ms)^-- BEGIN $code\n(.+?)\n-- END $code$")
    if (!$header.Success -or !$body.Success) { throw 'DBA SQL을 찾을 수 없습니다.' }
    return $header.Groups[1].Value.Replace('{CODE}', $code) + "`n" + $body.Groups[1].Value +
        "`nSELECT 'CIIP:MSSQL:${code}:END';"
}

# Names behind the counts of a direct query. They are shown only and never change the result.
function Get-CiipMssqlNames([string]$ItemId) {
    $code = $ItemId.Replace('-', '')
    $source = [IO.File]::ReadAllText((Join-Path $CiipMssqlLibrary 'mssql_catalog.sql')).Replace("`r`n", "`n")
    $body = [regex]::Match($source, "(?ms)^-- BEGIN $code NAMES\n(.+?)\n-- END $code NAMES$")
    if (!$body.Success) { throw '이름 조회문을 찾을 수 없습니다.' }
    if ($env:DB_HOST -or $env:DB_PORT) { $target = Get-CiipMssqlTarget; $server = "tcp:$($target.Name),$($target.Port)" }
    else { $server = Get-CiipMssqlLocalInstance }
    $label = switch ($ItemId) {
        { $_ -in @('D-03','D-05','D-09') } { '해당 계정'; break }
        'D-08' { '위반 또는 확인 필요 계정'; break }
        'D-10' { '수신 주소'; break }
        'D-23' { 'sysadmin 구성원'; break }
        'D-26' { '로그인 감사 수준'; break }
        default { '부여된 권한' }
    }
    foreach ($row in @(Invoke-CiipMssqlSql $server $script:CiipMssqlDatabase $body.Groups[1].Value)) {
        if ("$($row.Line)" -cmatch '(?s)\ACIIP:NAME:(.+):END\z') {
            $name = $Matches[1] -replace '[\p{Cc}\p{Zl}\p{Zp}]', ' '
            if ($ItemId -eq 'D-26') {
                $name = switch ($name) {
                    '0' { '0 (없음)' }
                    '1' { '1 (성공한 로그인만)' }
                    '2' { '2 (실패한 로그인만)' }
                    '3' { '3 (실패한 로그인과 성공한 로그인 모두)' }
                    'NULL' { '값 없음' }
                    default { $name }
                }
            }
            "- ${label}: $name"
        }
    }
}

function Get-CiipMssqlTarget {
    $name = $env:DB_HOST
    if (!$name) { $name = 'localhost' }
    $port = $env:DB_PORT
    if (!$port) { $port = '1433' }
    if ($name -notmatch '\A[a-z0-9._:\-]+\z' -or $port -notmatch '\A[1-9][0-9]{0,4}\z' -or [int]$port -gt 65535) {
        throw 'SQL Server 호스트와 포트를 확인하세요.'
    }
    return @{ Name = $name; Port = $port }
}

function Read-CiipMssqlFile([string]$Path) {
    if (![IO.Path]::IsPathRooted($Path)) { throw '파일의 절대경로가 필요합니다.' }
    $file = Invoke-CiipCommand { Get-Item -LiteralPath $Path -ErrorAction Stop } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $Path) -ErrorAction Stop" -Fields FullName,Length,Attributes
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt 8388608 -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw '일반 증적 파일이 필요합니다.' }
    $script:CiipMssqlSources.Add($file.FullName)
    $display = "[IO.File]::ReadAllLines($(ConvertTo-CiipArgument $file.FullName), [Text.UTF8Encoding]::new(`$false, `$true))"
    try { $text = [IO.File]::ReadAllLines($file.FullName, [Text.UTF8Encoding]::new($false, $true)) }
    catch { Add-CiipCommandResult -Display $display -Errors $_; throw }
    Add-CiipCommandResult -Display $display -Value ($text -join "`n")
    return $text
}

function Show-CiipMssqlPreview([string]$ItemId) {
    if ($script:CiipPriorPreview) { return }
    if ($CiipMssqlReviewState) {
        $block = New-CiipRecordBlock $CiipMssqlReviewState.CurrentRecord
    } else {
        # 개별 실행은 자료를 받기 전까지 수집된 항목 변수와 명령 기록만 사용한다.
        $facts = $script:command_result
        if (!$facts) { $facts = '- 점검 자료: 확인 불가' }
        $raw = if ($script:CiipCommands.Count) { $script:CiipOutputs -join "`n`n" }
               else { '(실행한 명령 없음: DB 조회 명령을 실행하지 않음)' }
        $lines = New-CiipTextBlock $ItemId $script:ITEM_NAME $script:inspection_summary `
            $script:diagnosis_result "$facts`n`n[원본 출력]`n$raw" '' $script:CiipReportTarget '' '' `
            $script:purpose $script:threat $script:criteria_good $script:criteria_bad $script:remediation
        $block = ConvertTo-CiipLines ($lines -join [Environment]::NewLine)
    }
    Show-CiipQuestionBlock $block -Preliminary
    $script:CiipPriorPreview = $block
}

function Read-CiipMssqlLine {
    try { $line = [Console]::ReadLine() } catch { $line = $null }
    if ($null -eq $line) {
        $script:EvidenceInputEnded = $true
        if ($CiipMssqlReviewState) { $CiipMssqlReviewState.Eof = $true }
    }
    return $line
}

function Request-CiipMssqlInput([string]$ItemId, [string]$Field, [string]$Database, [string]$Key, [switch]$Catalog) {
    if ($CiipMssqlReviewState) {
        $CiipMssqlReviewState.Needs[$ItemId] = $true
        if (!$CiipMssqlReviewState.Prompt -or $CiipMssqlReviewState.Eof -or $CiipMssqlReviewState.Asked.ContainsKey($Key)) { return }
        $CiipMssqlReviewState.Asked[$Key] = $true
    } elseif (Test-RunallMode) { return }
    $target = Get-CiipMssqlTarget
    if ($script:EvidenceInputEnded) { return }
    if ($Catalog) { $sqlText = Get-CiipMssqlEvidenceSql $ItemId }
    try { Show-CiipMssqlPreview $ItemId } catch { }
    try {
        [Console]::Error.WriteLine("[$ItemId] $($target.Name):$($target.Port) / $Database / $Field")
        if ($Catalog) {
            [Console]::Error.WriteLine('같은 대상 DB의 TCP 세션에서 sqlcmd -b -h -1 -W -w 65535로 아래 SQL을 실행하세요.')
            [Console]::Error.WriteLine($sqlText)
            [Console]::Error.WriteLine('조회 결과의 절대경로 또는 전체 결과를 입력하세요. 붙여넣기는 한 줄에 . 으로 마칩니다. Enter는 생략합니다.')
        } else {
            $format = @{
                APPROVED_LOGINS='승인된 활성 로그인 이름을 한 줄에 하나씩 기록합니다.'
                APPROVED_ADMIN_GRANTS='로그인|ROLE:sysadmin 또는 로그인|SYSTEM:CONTROL SERVER 형식으로 한 줄씩 기록합니다.'
                ACCOUNT_USAGE_EVIDENCE='로그인과 INDIVIDUAL, SHARED, NON_INTERACTIVE, UNKNOWN 중 사용 유형을 탭으로 구분합니다.'
                APPROVED_BUILD='기관에서 승인한 네 부분의 빌드 번호 한 줄을 기록합니다.'
            }
            [Console]::Error.WriteLine($format[$Field])
            [Console]::Error.WriteLine("같은 대상의 기관 문서 절대경로를 입력하세요. Enter는 생략합니다. 문서의 첫 두 줄은 다음과 같습니다.`nCIIP:TARGET:$($target.Name):$($target.Port):END`nCIIP:FIELD:${Field}:END")
        }
    } catch { }
    $line = Read-CiipMssqlLine
    if ([string]::IsNullOrWhiteSpace($line)) { return }
    if ([IO.Path]::IsPathRooted($line)) { return Read-CiipMssqlFile $line }
    if (!$Catalog) { return }
    $buffer = [Collections.Generic.List[string]]::new()
    $size = 0
    while ($null -ne $line -and $line -cne '.') {
        $size += [Text.Encoding]::UTF8.GetByteCount($line) + 1
        if ($size -le 8388608) { $buffer.Add($line) }
        $line = Read-CiipMssqlLine
    }
    if ($null -ne $line -and $size -le 8388608) {
        $script:CiipMssqlSources.Add('DBA 조회 결과 붙여넣기')
        Add-CiipCommandResult -Display 'DBA 조회 결과 붙여넣기 입력 읽기' -Value ($buffer -join "`n")
        return $buffer.ToArray()
    }
}

function ConvertFrom-CiipMssqlExport([string[]]$Lines, [string]$Code, [string]$Database) {
    $target = Get-CiipMssqlTarget
    $data = @($Lines | ForEach-Object { $_.Trim(' ', [char]9) } | Where-Object { $_ -cne '' })
    if ($data.Count -lt 7 -or $data[0] -cne "CIIP:MSSQL:${Code}:BEGIN" -or $data[-1] -cne "CIIP:MSSQL:${Code}:END" -or
        $data[1] -cnotmatch '\ACIIP:MSSQL:HOST:([A-Za-z0-9_.-]+):END\z') { throw '카탈로그 표지 또는 호스트 오류' }
    $machine = $Matches[1]
    if ($data[2] -cnotmatch '\ACIIP:MSSQL:ADDRESS:([0-9A-Fa-f:.]+):END\z') { throw '카탈로그 주소 오류' }
    $address = $Matches[1]
    $matchesTarget = $machine -ieq $target.Name -or $address -ceq $target.Name
    if ($target.Name -in @('localhost','127.0.0.1','::1')) {
        $matchesTarget = $machine -ieq [Net.Dns]::GetHostName()
    }
    $hex = [BitConverter]::ToString([Text.Encoding]::Unicode.GetBytes($Database)).Replace('-','')
    if (!$matchesTarget -or $data[3] -cne "CIIP:MSSQL:PORT:$($target.Port):END" -or
        $data[4] -ine "CIIP:MSSQL:DATABASE:${hex}:END") { throw '카탈로그 대상·포트·DB 불일치' }
    $rows = @($data[5..($data.Count-2)])
    if ($Code -in @('D02','D04')) {
        $kind = if ($Code -eq 'D02') { 'ACCOUNT' } else { 'GRANT' }
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $count = $null
        foreach ($line in $rows) {
            if ($line -cmatch "\ACIIP:${Code}:COUNT:([1-9][0-9]{0,8}):END\z" -and $null -eq $count) { $count = [int]$Matches[1]; continue }
            if ($line -cnotmatch "\ACIIP:${Code}:${kind}:([^\x00-\x1f\x7f]+):END\z" -or !$names.Add($Matches[1])) { throw '목록의 중복 또는 형식 오류' }
        }
        if ($null -eq $count -or $names.Count -ne $count) { throw '목록 행 수 불일치' }
        foreach ($name in $names) {
            if ($Code -eq 'D02') { [pscustomobject]@{AccountName=$name;TotalAccounts=$count} }
            else {
                if ($name -cnotmatch '\A([^|]+)\|(ROLE:(?:sysadmin|securityadmin|serveradmin|setupadmin|processadmin|diskadmin|dbcreator|bulkadmin)|SYSTEM:CONTROL SERVER)\z') { throw '관리자 권한 항목 형식 오류' }
                [pscustomobject]@{AccountName=$Matches[1];GrantKind=$Matches[2];TotalGrants=$count}
            }
        }
        return
    }
    if ($rows.Count -ne 1 -or $rows[0] -cnotmatch "\ACIIP:${Code}:([^\x00-\x1f\x7f]+):END\z") { throw '카탈로그 행 수 또는 항목 오류' }
    $value = $Matches[1]
    if ($Code -eq 'D01') {
        if ($value -cnotin @('DISABLED','ACTIVE','ACTIVE_POLICY_OFF')) { throw '계정 상태 오류' }
        return [pscustomobject]@{LoginState=$value}
    }
    if ($Code -eq 'D25') {
        if ($value -cnotmatch '\A[0-9]+(?:\.[0-9]+){3}\z') { throw '빌드 형식 오류' }
        return [pscustomobject]@{ProductVersion=$value}
    }
    $columns = @{
        D03='Total PolicyOff ExpiryOff'; D05='Total PolicyOff'; D08='Total Strong Weak'; D09='Total PolicyOff'
        D10='Total Wildcard'; D11='Total Broad'; D16='Mode Disabled Policy'
        D17='AuditReaders ServerControllers AuditEditors RoleGrants'; D18='ObjectGrants SchemaGrants DatabaseGrants'
        D20='CatalogTotal NonDbo'; D21='ServerGrants DatabaseGrants'; D23='Enabled PublicExecute'
        D24='Procedures DirectGrants ScopedGrants'; D26='Total Enabled Started ServerSpecs DatabaseSpecs Filtered'
    }
    if (!$columns.ContainsKey($Code)) { throw '지원하지 않는 DBA 자료' }
    $names = $columns[$Code].Split(' '); $values = $value.Split(':')
    # D-24 material collected with the earlier SQL has no scoped count.
    if ($Code -eq 'D24' -and $values.Count -eq 2) { $names = $names[0..1] }
    if ($values.Count -ne $names.Count) { throw '집계 열 수 불일치' }
    $row = [ordered]@{}
    for ($i=0; $i -lt $names.Count; $i++) {
        if ($values[$i] -cnotmatch '\A[0-9]{1,9}\z') { throw '집계 형식 오류' }
        if ($Code -in @('D16','D23') -and $values[$i] -cnotmatch '\A[01]\z') { throw '설정 플래그 형식 오류' }
        $row[$names[$i]] = [int]$values[$i]
    }
    if ($Code -eq 'D20' -and $row.NonDbo -gt $row.CatalogTotal) { throw '소유자 집계 오류' }
    return [pscustomobject]$row
}

function Get-CiipMssqlLocalInstance {
    $services = @(Invoke-CiipMssqlProbe { Get-Service -ErrorAction Stop } 'Get-Service -ErrorAction Stop' | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2)
    if ($services.Count -ne 1 -or !$env:COMPUTERNAME) { throw '인스턴스 확인 필요' }
    if ($services[0].Name -like 'MSSQL$*') { return $env:COMPUTERNAME + '\' + $services[0].Name.Substring(6) }
    return $env:COMPUTERNAME
}

function Get-CiipMssqlRows([string]$ItemId, [string]$Database, [string]$Query) {
    $target = Get-CiipMssqlTarget
    $code = $ItemId.Replace('-',''); if ($code -eq 'D06') { $code='D02' }
    $key = "catalog/$($target.Name):$($target.Port)/$Database/$code"
    if ($CiipMssqlReviewState -and $ItemId -in @('D-21','D-25') -and $null -ne $script:CiipCommands) {
        $script:CiipReferenceTrace = $key
    }
    if ($CiipMssqlReviewState -and $CiipMssqlReviewState.Cache.ContainsKey($key)) {
        $script:CiipMssqlSubmitted = $CiipMssqlReviewState.Submitted.ContainsKey($key)
        Restore-CiipMssqlTrace $key
        return $CiipMssqlReviewState.Cache[$key]
    }
    $nativeSucceeded = $false
    $recorded = $script:CiipCommands.Count
    $sourceOffset = $script:CiipMssqlSources.Count
    $alreadyAttempted = $CiipMssqlReviewState -and $CiipMssqlReviewState.Attempted.ContainsKey($key)
    if ($alreadyAttempted -and $CiipMssqlReviewState.Commands) {
        Restore-CiipMssqlTrace $key
    }
    try {
        if ($CiipMssqlReviewState) {
            if ($alreadyAttempted) { throw '직전 자동 조회 결과가 없습니다.' }
            $CiipMssqlReviewState.Attempted[$key] = $true
        }
        if ($env:DB_HOST -or $env:DB_PORT) { $server = "tcp:$($target.Name),$($target.Port)" }
        else { $server = Get-CiipMssqlLocalInstance }
        Import-Module SqlServer -ErrorAction SilentlyContinue
        $rows = @(Invoke-CiipMssqlSql $server $Database $Query)
        $nativeSucceeded = $true
    } catch {
        $rows = @()
        if ($alreadyAttempted) {
            $script:CiipMssqlFailure = $CiipMssqlReviewState.Failures[$key]
        } else {
            # Keep raw provider messages and connection details out of both reports.
            $script:CiipMssqlFailure = switch -Regex ($_.Exception.Message) {
                'certificate chain was issued by an authority that is not trusted|신뢰되지 않은 기관에서 인증서 체인' {
                    'SQL 자동 조회 실패 (인증서 신뢰 오류)'
                    break
                }
                'timeout expired|timed out|시간 초과' { 'SQL 자동 조회 실패 (시간 초과)'; break }
                default { 'SQL 자동 조회 실패' }
            }
            if ($CiipMssqlReviewState) { $CiipMssqlReviewState.Failures[$key] = $script:CiipMssqlFailure }
        }
    }
    if (!$alreadyAttempted) { Save-CiipMssqlTrace $key $recorded $sourceOffset }
    if (!$rows.Count -and !($nativeSucceeded -and $code -eq 'D20')) {
        $field = "CATALOG_$code"
        $path = [Environment]::GetEnvironmentVariable("CIIP_MSSQL_$field")
        try {
            $lines = if ($path) { Read-CiipMssqlFile $path } else { Request-CiipMssqlInput $ItemId $field $Database $key -Catalog }
            if (!$lines) { throw [OperationCanceledException]::new('카탈로그 미제출') }
            $rows = @(ConvertFrom-CiipMssqlExport $lines $code $Database)
        } catch [OperationCanceledException] { throw } catch {
            $script:CiipMssqlEvidenceRejected = $true
            throw
        }
        $script:CiipMssqlSubmitted = $true
        if ($CiipMssqlReviewState) { $CiipMssqlReviewState.Submitted[$key] = $true }
    }
    if ($CiipMssqlReviewState) {
        $CiipMssqlReviewState.Cache[$key] = $rows
        Save-CiipMssqlTrace $key $recorded $sourceOffset
    }
    return $rows
}

function Get-CiipMssqlPolicy([string]$ItemId, [string]$Field) {
    $target = Get-CiipMssqlTarget
    $key="policy/$($target.Name):$($target.Port)/$Field"
    $value = [Environment]::GetEnvironmentVariable("CIIP_MSSQL_$Field")
    if (!$value -and $Field -eq 'APPROVED_LOGINS') { $value=$env:CIIP_MSSQL_APPROVED_ACCOUNTS }
    if ($value) {
        if ($Field -eq 'APPROVED_BUILD' -and $value -cmatch '\A[0-9]+(?:\.[0-9]+){3}\z') {
            return @{ Lines=@($value) }
        }
        $resolved = Invoke-CiipCommand { Convert-Path -LiteralPath $value -ErrorAction Stop } -Display "Convert-Path -LiteralPath $(ConvertTo-CiipArgument $value) -ErrorAction Stop"
        $lines = @(Read-CiipMssqlFile $resolved)
        # Preserve explicit plain-list environment inputs. A marked document must verify its scope.
        if (!@($lines | Where-Object { $_ -cmatch '^CIIP:(TARGET|FIELD):' }).Count -and $Field -ne 'APPROVED_BUILD') {
            return @{ Lines=$lines }
        }
    } else {
        $lines = @(Request-CiipMssqlInput $ItemId $Field 'master' $key)
        if (!$lines.Count) { return }
    }
    if ($lines.Count -lt 3 -or $lines[0] -cne "CIIP:TARGET:$($target.Name):$($target.Port):END" -or
        $lines[1] -cne "CIIP:FIELD:${Field}:END") {
        $script:CiipMssqlEvidenceRejected = $true
        return
    }
    $body = @($lines[2..($lines.Count-1)])
    if (@($body | Where-Object { $_ -cmatch '^CIIP:(TARGET|FIELD):' }).Count) {
        $script:CiipMssqlEvidenceRejected = $true
        return
    }
    return @{ Lines=$body }
}

function Test-CiipMssqlLocalEvidenceTarget {
    if (!$env:DB_HOST) { return $true }
    return $env:DB_HOST -in @('localhost','127.0.0.1','::1',$env:COMPUTERNAME,[Net.Dns]::GetHostName())
}

function Initialize-CiipMssqlReport([string]$Database) {
    if ([string]::IsNullOrWhiteSpace($Database)) { $Database = 'master' }
    $target = Get-CiipMssqlTarget
    $server = $target.Name.ToLowerInvariant() + ':' + $target.Port
    if (!$env:DB_HOST -and !$env:DB_PORT) {
        try { $server = 'local:' + (Get-CiipMssqlLocalInstance).ToLowerInvariant() }
        catch { $server = 'local:unresolved' }
    }
    $script:CiipReportTarget = "$server/$Database"
    $script:CiipMssqlDatabase = $Database
    # Short path components keep Windows PowerShell 5.1 below MAX_PATH for ordinary installations.
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $serverKey = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($server))).Replace('-', '').Substring(0,24)
        $dbKey = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Database))).Replace('-', '').Substring(0,24)
    } finally { $sha.Dispose() }
    $script:CiipHistoryDirectory = Join-Path 'results/by-database' $serverKey
    $script:RESULT_DIR_BASE = Join-Path $script:CiipHistoryDirectory $dbKey
    if ($server -eq 'local:unresolved') { $script:CiipHistoryDirectory = $null }
}

function Save-CiipMssqlResult {
    param($ItemId, $ItemName, $Status, $FinalResult, $InspectionSummary, $CommandResult, $CommandExecuted,
          $GuidelinePurpose, $GuidelineThreat, $GuidelineCriteriaGood, $GuidelineCriteriaBad,
          $GuidelineRemediation, $ScriptDir)
    if ($script:CiipMssqlEvidenceRejected -and $FinalResult -eq 'MANUAL') {
        $PSBoundParameters['InspectionSummary'] = "$InspectionSummary 제출한 자료의 호스트·포트·DB와 조회 완료 여부를 확인하세요."
    }
    if ($FinalResult -eq 'MANUAL' -and !$script:CiipMssqlSubmitted -and
        $script:CiipMssqlFailure -and [string]::IsNullOrWhiteSpace($CommandResult)) {
        $PSBoundParameters['InspectionSummary'] += " $script:CiipMssqlFailure"
    }
    $gap = $null
    if ($FinalResult -eq 'GOOD' -and $ItemId -ne 'D-07') {
        if ($script:CiipMssqlSubmitted -and $ItemId -in @('D-02','D-06')) { $gap = 'DBA 제출 자료만으로는 다른 데이터베이스를 확인할 수 없습니다.' }
        if ($script:CiipMssqlSubmitted -and $ItemId -in @('D-01','D-04','D-08','D-16','D-23','D-24','D-25')) {
            $gap = 'DBA 제출 자료만으로는 양호로 판정하지 않습니다. 점검기가 DB에서 직접 조회한 결과가 필요합니다.'
        }
        try {
            if (!$env:DB_HOST -and !$env:DB_PORT) {
                $services = @(Invoke-CiipMssqlProbe { Get-Service -ErrorAction Stop } 'Get-Service -ErrorAction Stop' | Where-Object {
                    $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
                })
                if ($services.Count -gt 1) { $gap = "점검하지 않은 다른 SQL Server 인스턴스가 실행 중입니다($($services.Count)개)." }
            }
            if (!$gap -and $ItemId -in @('D-02','D-06') -and !$script:CiipMssqlSubmitted) {
                $target = Get-CiipMssqlTarget
                if ($env:DB_HOST -or $env:DB_PORT) { $server = "tcp:$($target.Name),$($target.Port)" }
                else { $server = Get-CiipMssqlLocalInstance }
                $rows = @(Invoke-CiipMssqlSql $server master 'SELECT COUNT(*) AS n FROM sys.databases WHERE containment <> 0')
                $count = 0
                if ($rows.Count -ne 1 -or [string]$rows[0].n -cnotmatch '^[0-9]+$' -or
                    ![int]::TryParse([string]$rows[0].n, [ref]$count)) {
                    $gap = '포함 데이터베이스 조회 결과가 없거나 유효한 단일 건수가 아닙니다.'
                } elseif ($count -gt 0) { $gap = "자체 인증 사용자를 둘 수 있는 포함 데이터베이스가 $count 개 있습니다." }
            }
        } catch { $gap = "$gap 점검하지 않은 다른 대상의 존재 여부를 확인하지 못했습니다.".Trim() }
        if ($gap) {
            $PSBoundParameters['FinalResult'] = 'MANUAL'
            $PSBoundParameters['Status'] = '수동진단'
            $PSBoundParameters['InspectionSummary'] += " $gap"
        }
    }
    if ($PSBoundParameters['FinalResult'] -ne 'MANUAL' -or $gap) {
        try {
            if ($env:DB_HOST -or $env:DB_PORT -or $script:CiipMssqlSubmitted) {
                $connected = Get-CiipMssqlTarget
                $shown = "$($connected.Name):$($connected.Port)"
            } else { $shown = Get-CiipMssqlLocalInstance }
        } catch { $shown = '확인 불가' }
        $PSBoundParameters['CommandResult'] = (@($CommandResult, "- 접속 대상: $shown") | Where-Object { $_ }) -join "`n"
    }
    if ([string]::IsNullOrWhiteSpace($PSBoundParameters['CommandResult'])) {
        $PSBoundParameters['CommandResult'] = '- 점검 자료: 확인 불가'
    }
    # Replay only this catalog entry's reference output on a policy recheck.
    $trace = $null
    if ($script:CiipReferenceTrace -and !$script:CiipMssqlSubmitted -and
        $CiipMssqlReviewState.Cache.ContainsKey($script:CiipReferenceTrace)) {
        $trace = $CiipMssqlReviewState.Commands[$script:CiipReferenceTrace]
    }
    # The catalog key alone cannot distinguish automatically selected local instances.
    $referenceTarget = "$ItemId/$script:CiipReportTarget"
    $targetChanged = $trace -and $trace.ContainsKey('ReferenceLines') -and (
        $trace.ReferenceTarget -cne $referenceTarget -or $script:CiipReportTarget -like 'local:unresolved/*')
    if (!$script:CiipMssqlSubmitted -and $PSBoundParameters['FinalResult'] -ne 'GOOD' -and
        $PSBoundParameters['CommandResult'] -notmatch '확인 불가' -and
        !$targetChanged -and
        $ItemId -in @('D-03','D-05','D-08','D-09','D-10','D-11','D-17','D-18','D-21','D-24')) {
        try { $names = @(Get-CiipMssqlNames $ItemId) } catch { $names = @('- 상세 이름: 조회하지 못함') }
        if ($names.Count) { $PSBoundParameters['CommandResult'] += "`n" + ($names -join "`n") }
    }
    if ($ItemId -in @('D-23','D-26') -and $PSBoundParameters['FinalResult'] -ne 'GOOD' -and !$gap -and
        ![string]::IsNullOrWhiteSpace($CommandResult)) {
        # Neither value is part of the DBA rows, and neither changes the result.
        $names = @()
        if (!$script:CiipMssqlSubmitted) { try { $names = @(Get-CiipMssqlNames $ItemId) } catch { } }
        if (!$names.Count) {
            $missing = if ($ItemId -eq 'D-23') { 'sysadmin 구성원' } else { '로그인 감사 수준' }
            $reason = if ($script:CiipMssqlSubmitted) { '제출 자료에 없음' } else { '조회하지 못함' }
            $names = @("- ${missing}: $reason")
        }
        $PSBoundParameters['CommandResult'] += "`n" + ($names -join "`n")
    }
    if ($script:CiipMssqlSubmitted -and $ItemId -in @(
        'D-03','D-05','D-08','D-09','D-10','D-11','D-17','D-18','D-20','D-21','D-24'
    )) {
        $PSBoundParameters['CommandResult'] += "`n- 집계만 제출됨. 이름은 제출 자료에 없음"
    }
    foreach ($source in $script:CiipMssqlSources) {
        $PSBoundParameters['CommandResult'] += "`n- 제출 자료: $source"
    }
    if (!$CommandExecuted) { $PSBoundParameters['CommandExecuted'] = '실행 없음: DB 조회 명령을 실행하지 않음' }
    try {
        if ($targetChanged) {
            $refLines = @('- 참고 자료: 확인 불가 (대상이 바뀜)')
        } elseif ($trace -and $trace.ContainsKey('ReferenceLines')) {
            $refLines = $trace.ReferenceLines
            foreach ($line in $trace.ReferenceCommands) { $script:CiipCommands.Add($line) }
            foreach ($line in $trace.ReferenceOutputs) { $script:CiipOutputs.Add($line) }
        } else {
            if ($trace) { $offset = $script:CiipCommands.Count }
            $refLines = @(Get-CiipMssqlReference $ItemId)
            if ($trace) {
                $trace.ReferenceTarget = $referenceTarget
                $trace.ReferenceLines = $refLines
                $trace.ReferenceCommands = @($script:CiipCommands | Select-Object -Skip $offset)
                $trace.ReferenceOutputs = @($script:CiipOutputs | Select-Object -Skip $offset)
            }
        }
        if ($refLines.Count) { $PSBoundParameters['CommandResult'] += "`n" + ($refLines -join "`n") }
    } catch { $PSBoundParameters['CommandResult'] += "`n- 참고 자료: 확인 불가" }
    Save-DualResult @PSBoundParameters
}

function Write-CiipMssqlNotes($Label, [object[]]$Rows) {
    if (!$Rows.Count) { "- 참고 ${Label}: 없음"; return }
    foreach ($entry in ($Rows | Select-Object -First 20)) {
        "- 참고 ${Label}: " + ([string]$entry -replace '[\p{Cc}\p{Zl}\p{Zp}]',' ')
    }
    if ($Rows.Count -gt 20) { "- 참고 ${Label}: 총 $($Rows.Count)건 (앞 20건 표시, 나머지 생략)" }
}

function Get-CiipMssqlHostNotes([string]$Code) {
    if ($Code -eq 'D-01') {
        foreach ($program in 'systeminfo.exe','ipconfig.exe','Get-Date') {
            try {
                if ($program -eq 'Get-Date') {
                    $data = @(Invoke-CiipCommand { Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz' } -Display "Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'")
                } else {
                    if ($program -eq 'ipconfig.exe') { $data = @(Invoke-CiipCommand { & ipconfig.exe /all } -Native -Display 'ipconfig.exe /all') }
                    else { $data = @(Invoke-CiipCommand { & systeminfo.exe } -Native -Display 'systeminfo.exe') }
                    if ($LASTEXITCODE -ne 0) { throw '실행 실패' }
                }
                Write-CiipMssqlNotes "점검 호스트 $program" $data
            } catch { "- 참고 점검 호스트 ${program}: 확인 불가" }
        }
    }
    if ($Code -notin @('D-13','D-26')) { return }
    if (!(Test-CiipMssqlLocalEvidenceTarget)) { '- 참고 Windows 레지스트리: 확인 불가 (원격 서버)'; return }
    $views = if ([Environment]::Is64BitOperatingSystem) { 64,32 } else { 32 }
    foreach ($bits in $views) {
        $view = "Registry$bits"
        $keyPath = if ($Code -eq 'D-13') { 'SOFTWARE\ODBC\ODBC.INI\ODBC Data Sources' }
                   else { 'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' }
        $title = if ($Code -eq 'D-13') { "$bits 비트 시스템 DSN / 드라이버" } else { "$bits 비트 인스턴스 / AuditLevel" }
        try {
            $read = {
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine',$view)
                try {
                    $key = $base.OpenSubKey($keyPath)
                    if (!$key) { return }
                    try {
                        foreach ($name in $key.GetValueNames()) {
                            $v = $key.GetValue($name)
                            if ($Code -eq 'D-26') {
                                if ($v -notmatch '^[a-zA-Z0-9_.@$#-]+$') { "$name / 확인 불가"; continue }
                                $sub = $base.OpenSubKey("SOFTWARE\Microsoft\Microsoft SQL Server\$v\MSSQLServer")
                                if (!$sub) { "$name / 확인 불가"; continue }
                                try { $v = $sub.GetValue('AuditLevel','없음') } finally { $sub.Dispose() }
                            }
                            "$name / $v"
                        }
                    } finally { $key.Dispose() }
                } finally { $base.Dispose() }
            }
            $data = @(Invoke-CiipMssqlProbe $read "RegistryKey.OpenBaseKey(LocalMachine,$view).OpenSubKey('$keyPath').GetValueNames() / GetValue ($title)")
            Write-CiipMssqlNotes $title $data
        } catch { "- 참고 ${title}: 확인 불가" }
    }
}

function Get-CiipMssqlReference([string]$Code) {
    try { Get-CiipMssqlHostNotes $Code } catch { '- 참고 Windows 정보: 확인 불가' }
    if ($Code -in @('D-01','D-02','D-03','D-05','D-06','D-08','D-09','D-11','D-16','D-18','D-23','D-24')) {
        try { Get-CiipMssqlExtraSql $Code } catch { '- 참고 SQL 상세: 확인 불가' }
    }
    if ($Code -eq 'D-26' -and $script:CiipMssqlSubmitted) {
        '- 참고 로그인 감사 수준: 확인 불가 (대상 SQL Server 속성의 보안 탭에서 로그인 감사 확인)'
        return
    }
    if ($Code -in @('D-21','D-25')) {
        $label = if ($Code -eq 'D-21') { 'DB 목록·다른 DB의 WITH GRANT OPTION' } else { '제품 업데이트' }
        $guide = if ($Code -eq 'D-21') { 'sys.databases와 각 DB의 sys.database_permissions에서 state=W 확인' }
                 else { 'SERVERPROPERTY의 ProductUpdateLevel·ProductUpdateReference 확인' }
        if ($script:CiipMssqlSubmitted -or $script:CiipReferenceBlocked -or !$script:CiipReferenceConnected) {
            $cause = if ($script:CiipMssqlSubmitted) { '제출 자료에 없음' }
                     elseif (!$script:CiipReferenceBlocked) { '접속 성공 미확인' }
                     else { $script:CiipReferenceFailure }
            "- 참고 ${label}: 확인 불가 ($cause)"
            "- 참고 DBA 확인: $guide"
            return
        }
        try {
            $sqlText = [IO.File]::ReadAllText((Join-Path $CiipMssqlLibrary 'mssql_catalog.sql')).Replace("`r`n","`n")
            $tag = $Code.Replace('-','')
            $queryPart = [regex]::Match($sqlText, "(?ms)^-- BEGIN $tag REFERENCE\n(.+?)\n-- END $tag REFERENCE$")
            if (!$queryPart.Success) { throw '조회문 없음' }
            if ($env:DB_HOST -or $env:DB_PORT) {
                $endpoint = Get-CiipMssqlTarget
                $instanceName = "tcp:$($endpoint.Name),$($endpoint.Port)"
            } else { $instanceName = Get-CiipMssqlLocalInstance }
            if ($script:CiipReferenceTrace -and !$env:DB_HOST -and !$env:DB_PORT -and
                $script:CiipReportTarget -cne "local:$($instanceName.ToLowerInvariant())/$script:CiipMssqlDatabase") {
                "- 참고 ${label}: 확인 불가 (대상이 바뀜)"
                return
            }
            $lines = @(Invoke-CiipMssqlSql $instanceName $script:CiipMssqlDatabase $queryPart.Groups[1].Value)
            if (!$lines.Count) { "- 참고 ${label}: 없음" }
            $grants = @($lines | Where-Object { $_.Line -clike 'CIIP:REF:GRANTS / *' } | ForEach-Object { $_.Line.Substring(9) })
            if ($grants.Count) { Write-CiipMssqlNotes 'DB별 권한' $grants }
            foreach ($entry in $lines) {
                if ($entry.Line -clike 'CIIP:REF:GRANTS / *') { continue }
                if ($entry.Line -cnotmatch '(?s)^CIIP:REF:(.+)$') { throw '응답 형식' }
                "- 참고 ${label}: " + ($Matches[1] -replace '[\p{Cc}\p{Zl}\p{Zp}]',' ')
            }
        } catch { "- 참고 ${label}: 확인 불가"; "- 참고 DBA 확인: $guide" }
        return
    }
    if ($Code -notin @('D-03','D-05','D-09','D-13')) { return }
    if (!(Test-CiipMssqlLocalEvidenceTarget)) {
        '- 참고 대상 Windows 정책·시스템 DSN: 확인 불가 (원격 서버)'
        return
    }
    if ($Code -eq 'D-13') {
        $nativeBits = if ([Environment]::Is64BitProcess) { 64 } else { 32 }
        "- 참고 기존 시스템 DSN 보기: $nativeBits 비트"
        # Get-CiipMssqlHostNotes already recorded each available view.
        return
    }

    $patterns = switch ($Code) {
        'D-03' { [ordered]@{'최소 암호 사용 기간(일)'='Minimum password age|최소 암호 사용 기간'; '최대 암호 사용 기간(일)'='Maximum password age|최대 암호 사용 기간'; '최소 암호 길이'='Minimum password length|최소 암호 길이'} }
        'D-05' { [ordered]@{'암호 이력 개수'='Length of password history maintained|유지되는 암호 기록(?:의)? 길이|유지할 암호 기록 수|암호 기록 길이'} }
        'D-09' { [ordered]@{'잠금 임계값'='Lockout threshold|잠금 임계값'; '잠금 기간(분)'='Lockout duration|잠금 기간'; '잠금 관찰 시간(분)'='Lockout observation window|잠금 관찰 시간|잠금 카운터 재설정(?: 시간)?'} }
    }
    try {
        $netRows = @(Invoke-CiipCommand { net.exe accounts } -Native -Display 'net.exe accounts')
        if ($LASTEXITCODE -ne 0) { $netRows = @() }
    } catch { $netRows = @() }
    foreach ($fieldName in $patterns.Keys) {
        $pattern = '^\s*(?:' + $patterns[$fieldName] + ')\s*(?:\([^:]*\))?\s*:\s*(.+?)\s*$'
        $found = @($netRows | Where-Object { $_ -match $pattern })
        $value = if ($found.Count -eq 1) { $found[0] -replace $pattern,'$1' } else { '확인 불가' }
        "- 참고 net accounts ${fieldName}: $value"
    }
    if ($Code -ne 'D-03') { return }
    $keys = 'PasswordComplexity','MinimumPasswordLength','MaximumPasswordAge','PasswordHistorySize','LockoutBadCount'
    try {
        if (!$script:CiipWorkspace.Path) { throw '임시 폴더 없음' }
        $cfg = Join-Path $script:CiipWorkspace.Path (([guid]::NewGuid().ToString('N')) + '.inf')
        $merge = @()
        $machine = Invoke-CiipCommand { Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } -Fields PartOfDomain
        if ($null -eq $machine.PartOfDomain) { throw '정책 범위 미확인' }
        if ($machine.PartOfDomain) { $merge = @('/mergedpolicy') }
        Invoke-CiipCommand { secedit.exe /export @merge /cfg $cfg /areas SECURITYPOLICY USER_RIGHTS /log "$cfg.log" /quiet } -Native `
            -Display "secedit.exe /export $merge /cfg $(ConvertTo-CiipArgument $cfg) /areas SECURITYPOLICY USER_RIGHTS /log $(ConvertTo-CiipArgument "$cfg.log") /quiet" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw '내보내기 실패' }
        $more = '^\s*(?:Audit\w+|Se\w+(?:Privilege|Right)|MACHINE\\[^=]+)\s*='
        $filter = '(?i)^\s*(?:' + ($keys -join '|') + '|Audit\w+|Se\w+(?:Privilege|Right)|MACHINE\\[^=]+)\s*='
        $cfgRows = @(Invoke-CiipCommand { Get-Content -LiteralPath $cfg -ErrorAction Stop | Where-Object { $_ -match $filter } } `
            -Display "Get-Content -LiteralPath $(ConvertTo-CiipArgument $cfg) -ErrorAction Stop | Where-Object { `$_ -match '$filter' }")
        Write-CiipMssqlNotes 'secedit 감사·사용자 권한·레지스트리 정책' @($cfgRows -match $more)
        foreach ($keyName in $keys) {
            $values = @($cfgRows -match "^\s*$keyName\s*=")
            $value = if (!$values.Count) { '없음' } elseif ($values.Count -eq 1 -and $values[0] -match '=\s*(-?\d+)\s*$') { $Matches[1] } else { '확인 불가' }
            "- 참고 secedit ${keyName}: $value"
        }
    } catch { '- 참고 secedit: 확인 불가' }
}

function Get-CiipMssqlExtraSql([string]$Code) {
    $tag = $Code.Replace('-','')
    $label = switch ($Code) {
        { $_ -in @('D-01','D-16') } { $tag='SA'; 'sa 정책·만료·비활성'; break }
        { $_ -in @('D-03','D-05','D-09') } { $tag='LOGINS'; '로그인별 정책·만료·비활성'; break }
        'D-02' { $tag='HASHES'; '로그인별 비활성·비밀번호 해시' }
        'D-06' { '비활성 SQL 로그인' }
        'D-08' { '제품 버전·수준·에디션' }
        'D-11' { 'public 개체 권한' }
        'D-18' { 'public·guest 스키마 개체 / 소유자' }
        'D-23' { 'sysadmin 구성원·유형 및 xp_cmdshell public 권한' }
        'D-24' { '레지스트리 프로시저별 실행 권한' }
    }
    if ($script:CiipMssqlSubmitted -or $script:CiipReferenceBlocked -or !$script:CiipReferenceConnected) {
        $cause = if ($script:CiipMssqlSubmitted) { '제출 자료에 없음' } else { $script:CiipReferenceFailure }
        "- 참고 ${label}: 확인 불가 ($cause)"
        return
    }
    try {
        $sql = [IO.File]::ReadAllText((Join-Path $CiipMssqlLibrary 'mssql_catalog.sql')).Replace("`r`n","`n")
        $part = [regex]::Match($sql, "(?ms)^-- BEGIN $tag REFERENCE\n(.+?)\n-- END $tag REFERENCE$")
        if (!$part.Success) { throw '조회문 없음' }
        if ($env:DB_HOST -or $env:DB_PORT) {
            $endpoint = Get-CiipMssqlTarget
            $server = "tcp:$($endpoint.Name),$($endpoint.Port)"
        } else {
            $server = Get-CiipMssqlLocalInstance
            if ($script:CiipReportTarget -and $script:CiipReportTarget -cne "local:$($server.ToLowerInvariant())/$script:CiipMssqlDatabase") { throw '대상 변경' }
        }
        $rows = @(Invoke-CiipMssqlSql $server $script:CiipMssqlDatabase $part.Groups[1].Value)
        $values = @(foreach ($row in $rows) {
            if ($row.Line -cnotmatch '(?s)^CIIP:REF:(.+)$') { throw '응답 형식' }
            $Matches[1]
        })
        Write-CiipMssqlNotes $label $values
    } catch { "- 참고 ${label}: 확인 불가" }
}
