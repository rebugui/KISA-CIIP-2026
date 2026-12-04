# Identify one running local SQL Server engine before reading its catalog.
function Get-MssqlRunningInstanceName {
    $services = @(Get-Service -ErrorAction Stop | Where-Object {
        $_.Status -eq 'Running' -and ($_.Name -eq 'MSSQLSERVER' -or $_.Name -like 'MSSQL$*')
    } | Select-Object -First 2)
    if ($services.Count -ne 1 -or -not $env:COMPUTERNAME) {
        throw "Cannot identify one running SQL Server instance."
    }
    $serverName = $env:COMPUTERNAME
    if ($services[0].Name -like 'MSSQL$*') {
        $serverName += '\' + $services[0].Name.Substring(6)
    }
    return $serverName
}

function Get-MssqlActiveLoginNames {
    $serverName = Get-MssqlRunningInstanceName
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $inventoryQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT name AS AccountName, COUNT_BIG(*) OVER () AS TotalAccounts
    FROM sys.server_principals
    WHERE type IN ('S','U','G','E','X') AND is_disabled = 0
      AND name NOT IN ('##MS_PolicyEventProcessingLogin##','##MS_PolicyTsqlExecutionLogin##');
"@

    $accounts = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $inventoryQuery -ErrorAction Stop)
    foreach ($row in $rows) {
        if ("$($row.TotalAccounts)" -cne "$($rows.Count)" -or
            $row.AccountName -isnot [string] -or $row.AccountName -cmatch '^[ ]*$|[\x00-\x1f\x7f]' -or
            -not $accounts.Add($row.AccountName)) {
            throw "Invalid SQL Server account inventory."
        }
    }
    if ($accounts.Count -eq 0) {
        throw "SQL Server account inventory is incomplete."
    }
    return ,$accounts
}

function Get-MssqlLoginPolicyCounts {
    $policyQuery = @"
IF IS_SRVROLEMEMBER('sysadmin') = 1
    SELECT COUNT_BIG(*) AS Total,
           COUNT_BIG(CASE WHEN is_policy_checked = 0 THEN 1 END) AS PolicyOff,
           COUNT_BIG(CASE WHEN is_expiration_checked = 0 THEN 1 END) AS ExpiryOff
    FROM sys.sql_logins WHERE is_disabled = 0;
"@

    $serverName = Get-MssqlRunningInstanceName
    Import-Module SqlServer -ErrorAction SilentlyContinue
    $rows = @(Invoke-Sqlcmd -ServerInstance $serverName -Database master -Query $policyQuery -ErrorAction Stop)
    if ($rows.Count -ne 1) {
        throw "SQL Server login policy inventory is incomplete."
    }
    $row = $rows[0]
    $counts = @($row.Total, $row.PolicyOff, $row.ExpiryOff)
    if (@($counts | Where-Object { "$_" -cnotmatch '\A[0-9]{1,9}\z' }).Count -gt 0) {
        throw "Invalid SQL Server login policy counts."
    }
    $total, $policyOff, $expiryOff = $counts | ForEach-Object { [int]$_ }
    if ($policyOff -gt $total -or $expiryOff -gt $total) {
        throw "Inconsistent SQL Server login policy counts."
    }
    return @{ Total = $total; PolicyOff = $policyOff; ExpiryOff = $expiryOff }
}
