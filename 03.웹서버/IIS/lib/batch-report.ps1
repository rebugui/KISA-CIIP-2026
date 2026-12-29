. (Join-Path $PSScriptRoot "evidence.ps1")
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
# 결과 디렉토리 기본 경로
$SCRIPT:RESULT_DIR_BASE = "results"
$SCRIPT:DATE_SUFFIX = (Get-Date).ToString("yyyyMMdd")
$SCRIPT:TIMESTAMP = (Get-Date).ToString("yyyyMMdd_HHmmss")

# PowerShell 7 can convert ISO text in evidence and interview answers to local time.
# Preserve strings in the flat fields and the two nested report objects.
function ConvertFrom-CiipItemJson {
    param([string]$Json)
    if ($PSVersionTable.PSVersion -ge [version]'7.5') {
        return ConvertFrom-Json -InputObject $Json -DateKind String -ErrorAction Stop
    }
    $item = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
    if ($PSVersionTable.PSVersion.Major -eq 7 -and $item -is [pscustomobject]) {
        $doc = [System.Text.Json.JsonDocument]::Parse($Json)
        try {
            foreach ($field in $item.PSObject.Properties) {
                if ($field.Value -is [datetime]) {
                    $field.Value = $doc.RootElement.GetProperty($field.Name).GetString()
                } elseif ($field.Value -is [pscustomobject]) {
                    foreach ($part in $field.Value.PSObject.Properties) {
                        if ($part.Value -is [datetime]) {
                            $part.Value = $doc.RootElement.GetProperty($field.Name).GetProperty($part.Name).GetString()
                        }
                    }
                }
            }
        } finally {
            $doc.Dispose()
        }
    }
    return $item
}

function Get-Hostname {
    return [System.Net.Dns]::GetHostName()
}

function Initialize-RunallTextFile {
    <#
    .SYNOPSIS
        run_all 텍스트 파일 헤더 초기화 (Unix 형식)

    .PARAMETER Category
        카테고리 (예: "DBMS", "Unix")

    .PARAMETER Platform
        플랫폼 (예: "PostgreSQL", "Debian")

    .PARAMETER ScriptDir
        스크립트 디렉토리 경로

    .EXAMPLE
        $TXT_FILE = Initialize-RunallTextFile -Category "DBMS" -Platform "PostgreSQL" -ScriptDir $ScriptDir
    #>
    param(
        [string]$Category,
        [string]$Platform,
        [string]$ScriptDir,
        [string]$RunTimestamp
    )

    $hostname = Get-Hostname
    $timestamp = if ([string]::IsNullOrWhiteSpace($RunTimestamp)) { Get-Date -Format "yyyyMMdd_HHmmss" } else { $RunTimestamp }
    $dateSuffix = if ($timestamp -match '^([0-9]{8})(?:_|$)') { $Matches[1] } else { Get-Date -Format "yyyyMMdd" }
    $resultDir = Join-Path $ScriptDir "$RESULT_DIR_BASE\$dateSuffix"

    # 결과 디렉토리 생성
    if (-not (Test-Path -LiteralPath $resultDir)) {
        New-CiipReportDirectory -Path $resultDir
    }

    # 텍스트 파일 경로 설정
    $normalizedCategory = $Category -replace ' ', '_'  # 공백을 언더스코어로 변환
    $txtFile = Join-Path $resultDir "${hostname}_${normalizedCategory}_${Platform}_all_results_${timestamp}.txt"

    # 헤더 생성
    $header = @"
==============================================================================
KISA-CIIP-2026 Vulnerability Assessment Scripts
Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
==============================================================================

=================================================================
KISA 취약점 진단 시스템 - 전체 항목 진단 결과
=================================================================

카테고리: ${Category}
플랫폼: ${Platform}
진단 시간: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
호스트네임: ${hostname}

-----------------------------------------------------------------
상세 진단 결과
-----------------------------------------------------------------
"@

    Write-CiipReportFile -Path $txtFile -Lines (ConvertTo-CiipLines $header)

    return $txtFile
}

function New-CiipRecordBlock {
    param($Record, [switch]$IncludeResponse)
    $summary = if ($Record.inspection) { $Record.inspection.summary } else { $Record.summary }
    $guide = $Record.guideline
    $response = $statement = ''
    if ($IncludeResponse) {
        $response = $Record.operator_statement_status
        $statement = $Record.operator_statement
    }
    $lines = New-CiipTextBlock $Record.item_id $Record.item_name $summary $Record.final_result `
        $Record.command_result $Record.command $Record.report_target $response $statement `
        $guide.purpose $guide.security_threat $guide.judgment_criteria_good `
        $guide.judgment_criteria_bad $guide.remediation
    ConvertTo-CiipLines ($lines -join [Environment]::NewLine)
}

function Show-CiipBatchResult($Record) {
    try { Write-Host (New-CiipRecordBlock $Record) } catch { }
}

function Add-CiipBatchStatement {
    param($Record, [switch]$InputClosed)
    if ($Record.final_result -ne 'MANUAL') { return }
    $status = "미질문"
    if (-not $script:EvidenceInputEnded) {
        if ($InputClosed) {
            $script:EvidenceInputEnded = $true
            $statement = ''
        } else {
            try { Show-CiipQuestionBlock (New-CiipRecordBlock $Record) } catch { }
            $statement = Read-OperatorStatement $Record.item_id $Record.inspection.summary
        }
        $status = Get-CiipStatementStatus -Statement $statement
        if ($Record.PSObject.Properties['operator_statement'] -and $Record.operator_statement) {
            $previous = [string]$Record.operator_statement
            $statement = if ($statement) { $previous + [Environment]::NewLine + $statement } else { $previous }
        }
        $Record | Add-Member -Force -NotePropertyName operator_statement -NotePropertyValue $statement
    }
    $Record | Add-Member -Force -NotePropertyName operator_statement_status -NotePropertyValue $status
}

function Append-RunallTextResult {
    <#
    .SYNOPSIS
        JSON 결과를 텍스트 파일에 추가 (Unix 형식)

    .PARAMETER JsonObj
        JSON 객체 문자열

    .PARAMETER TxtFile
        텍스트 파일 경로

    .EXAMPLE
        Append-RunallTextResult -JsonObj $jsonOutput -TxtFile $TXT_FILE
    #>
    param(
        [string]$JsonObj,
        [string]$TxtFile
    )

    try {
        $json = ConvertFrom-CiipItemJson $JsonObj

        $content = [Environment]::NewLine + (New-CiipRecordBlock $json -IncludeResponse)
    }
    catch {
        throw "JSON 파싱 실패: $_"
    }
    Add-Content -LiteralPath $TxtFile -Value $content -Encoding UTF8 -ErrorAction Stop
}

function Get-RunallCheckResult {
    param([string]$Path, [string]$ItemId, [string[]]$CheckArguments = @())

    $reason = "스크립트 누락"
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $reason = "스크립트 실행 실패"
        # 자식이 결과 저장 전에 중단돼도 이 호출에서 만든 폴더만 정리한다.
        $ciipBatchGuard = @{Workspace=$null}
        try {
            $output = @(& $Path @CheckArguments 2>&1)
            if ($?) {
                $reason = "결과 JSON 누락, 중복 또는 항목 불일치"
                $parsed = @(
                    foreach ($entry in $output) {
                        if ($entry -isnot [string] -or -not $entry.TrimStart().StartsWith("{")) { continue }
                        try { ConvertFrom-CiipItemJson $entry } catch { continue }
                    }
                )
                $acceptedIds = @($ItemId)
                if ($ItemId -cmatch '^P-([0-9]{2})$') {
                    $acceptedIds += "PC-$($Matches[1])"
                }
                if ($parsed.Count -eq 1 -and $parsed[0].item_id -cin $acceptedIds -and
                    $parsed[0].final_result -cin @("GOOD", "VULNERABLE", "MANUAL", "N/A")) {
                    $record = $parsed[0]
                    $expectedStatus = @{
                        GOOD = "양호"
                        VULNERABLE = "취약"
                        MANUAL = "수동진단"
                        "N/A" = "N/A"
                    }[$record.final_result]
                    # 판정과 항목 번호만 있고 설명이 없으면 근거를 확인할 수 없다.
                    if (-not $record.PSObject.Properties["inspection"] -or
                        [string]::IsNullOrWhiteSpace([string]$record.inspection.summary)) {
                        $reason = "판정 설명 누락"
                    } elseif ($record.inspection.status -ceq $expectedStatus) {
                        return $record
                    } else {
                        $reason = "inspection.status와 final_result 불일치"
                    }
                }
            }
        }
        catch { }
        finally {
            if ($ciipBatchGuard.Workspace) { Stop-CiipWorkspace $ciipBatchGuard.Workspace }
        }
    }
    return @{
        item_id = $ItemId
        item_name = $ItemId
        final_result = "ERROR"
        command = "실행 명령 미확인: 점검 결과를 받지 못함"
        inspection = @{ summary = $reason }
    }
}

function New-RunallAggregatedResults {
    <#
    .SYNOPSIS
        run_all 통합 결과 생성 (JSON + 텍스트 푸터)

    .PARAMETER Category
        카테고리

    .PARAMETER Platform
        플랫폼

    .PARAMETER ScriptDir
        스크립트 디렉토리

    .PARAMETER TotalItems
        총 항목 수

    .PARAMETER ResultsJson
        결과 JSON 배열 (passed/failed는 JSON에서 추출)

    .EXAMPLE
        New-RunallAggregatedResults -Category "DBMS" -Platform "PostgreSQL" -ScriptDir $ScriptDir -TotalItems 26 -ResultsJson $results
    #>
    param(
        [string]$Category,
        [string]$Platform,
        [string]$ScriptDir,
        [int]$TotalItems,
        [string[]]$ResultsJson,
        [string]$RunTimestamp
    )

    $hostname = Get-Hostname
    $timestamp = if ([string]::IsNullOrWhiteSpace($RunTimestamp)) { Get-Date -Format "yyyyMMdd_HHmmss" } else { $RunTimestamp }
    $dateSuffix = if ($timestamp -match '^([0-9]{8})(?:_|$)') { $Matches[1] } else { Get-Date -Format "yyyyMMdd" }
    $resultDir = Join-Path $ScriptDir "$RESULT_DIR_BASE\$dateSuffix"

    # 결과 디렉토리 생성
    if (-not (Test-Path -LiteralPath $resultDir)) {
        New-CiipReportDirectory -Path $resultDir
    }

    # ResultsJson에서 passed/failed 추출
    $goodItemsArray = @()       # 양호 (GOOD)
    $vulnItemsArray = @()       # 취약 (VULNERABLE)
    $manualItemsArray = @()      # 수동진단 (MANUAL)
    $naItemsArray = @()          # 해당 없음 (N/A)
    $errorItemsArray = @()       # 진단 실패
    $executionErrors = @()
    $resultsJsonArray = @()

    foreach ($jsonObj in $ResultsJson) {
        try {
            $parsed = ConvertFrom-CiipItemJson $jsonObj
            $resultsJsonArray += $parsed

            # final_result에 따라 분류
            switch ($parsed.final_result) {
                "GOOD" {
                    $goodItemsArray += $parsed.item_id
                }
                "VULNERABLE" {
                    $vulnItemsArray += $parsed.item_id
                }
                "MANUAL" {
                    $manualItemsArray += $parsed.item_id
                }
                "N/A" {
                    $naItemsArray += $parsed.item_id
                }
                default {
                    $errorItemsArray += $parsed.item_id
                    $reason = $parsed.inspection.summary
                    if ([string]::IsNullOrWhiteSpace($reason)) { $reason = "진단 결과 오류" }
                    $executionErrors += @{ item_id = $parsed.item_id; reason = $reason }
                }
            }
        }
        catch {
            $errorItemsArray += "잘못된 JSON 결과"
            $executionErrors += @{ item_id = $null; reason = "잘못된 JSON 결과" }
            Write-Warning "결과 JSON을 해석할 수 없습니다."
        }
    }

    $goodCount = $goodItemsArray.Count
    $vulnCount = $vulnItemsArray.Count
    $manualCount = $manualItemsArray.Count
    $errorCount = $errorItemsArray.Count
    $naCount = $naItemsArray.Count

    # 통계를 텍스트 파일에 append
    if ($Script:TXT_FILE -and (Test-Path -LiteralPath $Script:TXT_FILE)) {
        $goodRate = if ($TotalItems -gt 0) { "{0:N1}" -f (($goodCount * 100.0) / $TotalItems) } else { "0.0" }

        $stats = @"

-----------------------------------------------------------------
진단 통계
-----------------------------------------------------------------
총 항목: ${TotalItems}
양호: ${goodCount}
취약: ${vulnCount}
N/A: ${naCount}
진단 실패: ${errorCount}
수동: ${manualCount}
양호율: ${goodRate}%

-----------------------------------------------------------------
양호 항목 (${goodCount}개)
-----------------------------------------------------------------
$($goodItemsArray -join "`n")

-----------------------------------------------------------------
취약 항목 (${vulnCount}개)
-----------------------------------------------------------------
$($vulnItemsArray -join "`n")

-----------------------------------------------------------------
수동 진단 항목 (${manualCount}개)
-----------------------------------------------------------------
$($manualItemsArray -join "`n")

-----------------------------------------------------------------
해당 없음 항목 (${naCount}개)
-----------------------------------------------------------------
$($naItemsArray -join "`n")

-----------------------------------------------------------------
진단 실패 항목 (${errorCount}개)
-----------------------------------------------------------------
$($errorItemsArray -join "`n")

"@

        Add-Content -LiteralPath $Script:TXT_FILE -Value (ConvertTo-CiipLines $stats) -Encoding UTF8 -ErrorAction Stop

        # 텍스트 파일에 푸터 추가
        $footer = @"

=================================================================
진단 시간: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss")
=================================================================
"@

        Add-Content -LiteralPath $Script:TXT_FILE -Value (ConvertTo-CiipLines $footer) -Encoding UTF8 -ErrorAction Stop
        Write-Host "📄 통합 텍스트 결과 완료: $Script:TXT_FILE"
    }

    # JSON 통합 결과 생성
    $normalizedCategory = $Category -replace ' ', '_'  # 공백을 언더스코어로 변환
    $jsonFile = Join-Path $resultDir "${hostname}_${normalizedCategory}_${Platform}_all_results_${timestamp}.json"

    $jsonContent = @{
        category = $Category
        platform = $Platform
        runtime = "ps1"
        total_items = $TotalItems
        good_items = $goodCount
        vulnerable_items = $vulnCount
        manual_items = $manualCount
        not_applicable_items = $naCount
        error_items = $errorCount
        execution_errors = $executionErrors
        timestamp = (Get-Date).ToString("o")
        hostname = $hostname
        items = $resultsJsonArray
    } | ConvertTo-Json -Depth 10

    Write-CiipReportFile -Path $jsonFile -Lines $jsonContent
    Write-Host "📊 통합 JSON 결과 저장: $jsonFile"
}
