. (Join-Path $PSScriptRoot "item-report.ps1")

# HKCU evidence belongs to the Windows user who ran this check.
try {
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    if ([string]::IsNullOrWhiteSpace($sid)) { throw 'Missing Windows user SID' }
    $SCRIPT:CiipReportTarget = "windows-user:$sid"
} catch {
    $SCRIPT:CiipReportTarget = 'windows-user:unresolved'
    $SCRIPT:CiipHistoryDirectory = $null
}
