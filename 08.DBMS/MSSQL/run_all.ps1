# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-03-31
# ============================================================================
# MSSQL Database Vulnerability Assessment - All Check Runner
# ============================================================================

#Requires -Version 5.1

$ErrorActionPreference = 'Stop'

$SCRIPT_DIR = $PSScriptRoot
$CATEGORY = "DBMS"
$PLATFORM = "MSSQL"
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
. (Join-Path $SCRIPT_DIR 'lib/batch-report.ps1')
Initialize-CiipMssqlReport $env:CIIP_MSSQL_DATABASE

$items = @(1..26 | ForEach-Object { "D-{0:00}" -f $_ })
$argumentsByItem = @{}
if ($env:CIIP_RUN_ALL_ARGUMENTS) {
    $argumentJson = Get-Content -LiteralPath $env:CIIP_RUN_ALL_ARGUMENTS -Raw -Encoding UTF8
    $argumentMap = ConvertFrom-Json -InputObject $argumentJson -ErrorAction Stop
    if ($argumentJson.TrimStart() -notmatch '^\{' -or $null -eq $argumentMap) {
        throw "CIIP_RUN_ALL_ARGUMENTS에는 항목 ID를 문자열 배열에 연결하는 JSON 개체가 필요합니다."
    }
    foreach ($entry in $argumentMap.PSObject.Properties) {
        if ($entry.Name -cnotin $items -or $entry.Value -isnot [array] -or
            @($entry.Value | Where-Object { $_ -isnot [string] }).Count -gt 0) {
            throw "CIIP_RUN_ALL_ARGUMENTS 항목 또는 인수 배열이 잘못되었습니다: $($entry.Name)"
        }
        $argumentsByItem[$entry.Name] = $entry.Value
    }
}
$CiipMssqlReviewState = @{
    Prompt = $false
    Eof = $false
    Submitted = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::Ordinal)
    Attempted = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::Ordinal)
    Failures = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    Needs = @{}
    Cache = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    Asked = [Collections.Generic.Dictionary[string,bool]]::new([StringComparer]::Ordinal)
}
$records = @{}
$results = @()
$failed = 0
$runTimestamp = (Get-Date -Format "yyyyMMdd_HHmmss") + "_" + [guid]::NewGuid().ToString("N")
$TXT_FILE = Initialize-RunallTextFile -Category $CATEGORY -Platform $PLATFORM -ScriptDir $SCRIPT_DIR -RunTimestamp $runTimestamp
$previousMode = $env:POWERSHELL_RUNALL_MODE
$env:POWERSHELL_RUNALL_MODE = "1"

try {
    foreach ($item in $items) {
        Write-Host "진단 중 $item"
        $script = Join-Path $SCRIPT_DIR (($item -replace "-", "") + "_check.ps1")
        $checkArguments = @()
        if ($argumentsByItem.ContainsKey($item)) {
            $checkArguments = $argumentsByItem[$item]
        }
        $record = Get-RunallCheckResult -Path $script -ItemId $item -CheckArguments $checkArguments
        $records[$item] = $record
    }
    $CiipMssqlReviewState.Prompt = $true
    foreach ($item in $items) {
        $record = $records[$item]
        if ($record.final_result -eq "MANUAL" -and $CiipMssqlReviewState.Needs.ContainsKey($item)) {
            $script = Join-Path $SCRIPT_DIR (($item -replace "-", "") + "_check.ps1")
            $checkArguments = @()
            if ($argumentsByItem.ContainsKey($item)) { $checkArguments = $argumentsByItem[$item] }
            $record = Get-RunallCheckResult -Path $script -ItemId $item -CheckArguments $checkArguments
        }
        if ($record.final_result -eq "ERROR") {
            $failed++
            Write-Warning "$item $($record.inspection.summary)"
        }
        $records[$item] = $record
    }
    $script:EvidenceInputEnded = $false
    foreach ($item in $items) {
        $record = $records[$item]
        if ($record.final_result -eq 'MANUAL' -and -not $script:EvidenceInputEnded) {
            $statement = Read-OperatorStatement $item $record.inspection.summary
            $record | Add-Member -Force -NotePropertyName operator_statement -NotePropertyValue $statement
        }
        $json = $record | ConvertTo-Json -Depth 10
        $results += $json
        Append-RunallTextResult -JsonObj $json -TxtFile $TXT_FILE
        if ($record.operator_statement) {
            Add-Content -LiteralPath $TXT_FILE -Encoding UTF8 -Value ("담당자 진술: " + $record.operator_statement)
        }
    }
}
finally {
    if ($null -eq $previousMode) {
        Remove-Item Env:POWERSHELL_RUNALL_MODE -ErrorAction SilentlyContinue
    }
    else {
        $env:POWERSHELL_RUNALL_MODE = $previousMode
    }
}

New-RunallAggregatedResults -Category $CATEGORY -Platform $PLATFORM -ScriptDir $SCRIPT_DIR `
    -TotalItems $items.Count -ResultsJson $results -RunTimestamp $runTimestamp

Write-Host "전체 $($items.Count)개 항목 처리, 실행 실패 ${failed}개"
if ($failed) { exit 1 }
exit 0
