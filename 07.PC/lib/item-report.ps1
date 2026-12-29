. (Join-Path $PSScriptRoot "evidence.ps1")
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8
# 결과 디렉토리 기본 경로
$SCRIPT:RESULT_DIR_BASE = "results"
$script:CiipCommands = $null
$script:CiipItemRoot = $SCRIPT_DIR
$script:CiipWorkspace = $null
$script:CiipWorkspaceFailed = $false
$SCRIPT:CiipReportTarget = $null
$script:CiipPriorPreview = $null
$script:EvidenceInputEnded = $false
$SCRIPT:CiipHistoryDirectory = "results"
$SCRIPT:DATE_SUFFIX = (Get-Date).ToString("yyyyMMdd")
$SCRIPT:TIMESTAMP = (Get-Date).ToString("yyyyMMdd_HHmmss")

function Get-Hostname {
    return [System.Net.Dns]::GetHostName()
}

function Test-RunallMode {
    # 향후 표준: POWERSHELL_RUNALL_MODE 사용 권장
    # 하위 호환성: 기존 환경 변수들도 지원 (WS/PC/WINDOWS_RUNALL_MODE)
    return ($env:POWERSHELL_RUNALL_MODE -eq "1" -or
            $env:WS_RUNALL_MODE -eq "1" -or
            $env:PC_RUNALL_MODE -eq "1" -or
            $env:WINDOWS_RUNALL_MODE -eq "1" -or
            $env:DBMS_RUNALL_MODE -eq "1")
}

function Get-PreviousInspectionId {
    param([string]$Directory, [string]$ItemId, [string]$Hostname)
    if ([string]::IsNullOrEmpty($CiipHistoryDirectory)) { return }
    $resultDir = Join-Path $Directory $CiipHistoryDirectory
    if (-not (Test-Path -LiteralPath $resultDir)) { return }
    if ([IO.File]::GetAttributes($resultDir) -band [IO.FileAttributes]::ReparsePoint) { return }
    $files = @(
        Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $resultDir -File -Filter '*.json'
        foreach ($folder in (Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $resultDir -Directory)) {
            if ($folder.Name -eq 'tmp' -or $folder.Name -like 'tmp-*' -or ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath $folder.FullName -Recurse -File -Filter '*.json'
        }
    ) | Sort-Object LastWriteTimeUtc, Name -Descending
    # 복사한 이전 보고서의 수정 시간이 최신이어도 이력의 마지막 기록을 우선한다.
    $candidates = [Collections.Generic.List[string]]::new()
    $referenced = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($file in $files) {
        try {
            $report = Get-Content -Raw -LiteralPath $file.FullName -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if ($report.hostname -ne $Hostname) { continue }
            $records = if ($report.items) { $report.items } else { $report }
            foreach ($record in $records) {
                if ($record.item_id -ne $ItemId -or $record.final_result -notin @('GOOD','VULNERABLE','MANUAL','N/A')) { continue }
                if ($record.hostname -and $record.hostname -ne $Hostname) { continue }
                if (![string]::Equals([string]$record.report_target, [string]$CiipReportTarget, [StringComparison]::Ordinal)) { continue }
                $id = if ($record.inspection_id) { [string]$record.inspection_id } else { "legacy:$($file.Name):$ItemId" }
                $candidates.Add($id)
                if ($record.previous_inspection_id) {
                    [void]$referenced.Add([string]$record.previous_inspection_id)
                }
            }
        } catch { continue }
    }
    foreach ($id in $candidates) {
        if (!$referenced.Contains($id)) { return $id }
    }
}

function New-ResultFilePath {
    param(
        [string]$ItemId,
        [string]$ScriptDir = $SCRIPT_DIR
    )

    $platformDir = Join-Path $ScriptDir "$RESULT_DIR_BASE\$DATE_SUFFIX"
    $hostname = Get-Hostname

    $resultsRoot = [IO.Path]::Combine($ScriptDir, 'results')
    if ([IO.Directory]::Exists($resultsRoot) -and
        ([IO.File]::GetAttributes($resultsRoot) -band [IO.FileAttributes]::ReparsePoint)) {
        throw '결과 폴더 연결 경로는 사용할 수 없습니다.'
    }
    # 날짜별 폴더 생성 (results/YYYYMMDD/ 구조)
    if (-not (Test-Path -LiteralPath $platformDir)) {
        New-CiipReportDirectory -Path $platformDir
    }

    # 결과 파일 경로 반환: {HOSTNAME}_{ITEM_ID}_result_{YYYYMMDD}_{HHMMSS}
    $baseName = "${hostname}_${ItemId}_result_${TIMESTAMP}_${inspectionId}"
    return @{
        BasePath = $platformDir
        BaseName = $baseName
        JsonPath = Join-Path $platformDir "${baseName}.json"
        TxtPath = Join-Path $platformDir "${baseName}.txt"
    }
}

function Generate-JsonContent {
    param(
        [string]$ItemId,
        [string]$ItemName,
        [string]$Status,
        [string]$FinalResult,
        [string]$InspectionSummary,
        [string]$CommandResult,
        [string]$CommandExecuted,
        [string]$GuidelinePurpose,
        [string]$GuidelineThreat,
        [string]$GuidelineCriteriaGood,
        [string]$GuidelineCriteriaBad,
        [string]$GuidelineRemediation
    )

    $json = @{
        item_id = $ItemId
        item_name = $ItemName
        inspection = @{
            summary = $InspectionSummary
            status = $Status
        }
        final_result = $FinalResult
        command = $CommandExecuted
        inspection_id = $inspectionId
        previous_inspection_id = $previousInspectionId
        operator_statement = [string]$operatorStatement
        command_result = $CommandResult
        guideline = @{
            purpose = $GuidelinePurpose
            security_threat = $GuidelineThreat
            judgment_criteria_good = $GuidelineCriteriaGood
            judgment_criteria_bad = $GuidelineCriteriaBad
            remediation = $GuidelineRemediation
        }
        timestamp = (Get-Date).ToString("o")
        hostname = (Get-Hostname)
    }

    if ($operatorStatementStatus) { $json.operator_statement_status = $operatorStatementStatus }
    if ($CiipReportTarget) { $json.report_target = $CiipReportTarget }
    return ($json | ConvertTo-Json -Depth 5)
}

function Save-JsonResult {
    param(
        [string]$ItemId,
        [string]$ItemName,
        [string]$Status,
        [string]$FinalResult,
        [string]$InspectionSummary,
        [string]$CommandResult,
        [string]$CommandExecuted,
        [string]$GuidelinePurpose,
        [string]$GuidelineThreat,
        [string]$GuidelineCriteriaGood,
        [string]$GuidelineCriteriaBad,
        [string]$GuidelineRemediation
    )

    $jsonContent = Generate-JsonContent -ItemId $ItemId `
        -ItemName $ItemName `
        -Status $Status `
        -FinalResult $FinalResult `
        -InspectionSummary $InspectionSummary `
        -CommandResult $CommandResult `
        -CommandExecuted $CommandExecuted `
        -GuidelinePurpose $GuidelinePurpose `
        -GuidelineThreat $GuidelineThreat `
        -GuidelineCriteriaGood $GuidelineCriteriaGood `
        -GuidelineCriteriaBad $GuidelineCriteriaBad `
        -GuidelineRemediation $GuidelineRemediation

    # Run-all 모드: stdout으로 JSON만 출력, 파일 생성 안함
    if (Test-RunallMode) {
        Write-Output $jsonContent
        return
    }

    # 이력 조회에 쓰이는 JSON은 저장 전에 검증한다.
    $null = $jsonContent | ConvertFrom-Json -ErrorAction Stop
    $paths = New-ResultFilePath -ItemId $ItemId
    Write-CiipReportFile -Path $paths.JsonPath -Lines $jsonContent
    return $paths.JsonPath
}

function Save-TextResult {
    <#
    .SYNOPSIS
        텍스트 결과 생성 및 저장

    .DESCRIPTION
        output_format.ps1의 New-TextResultContent를 사용하여
        텍스트 결과를 생성하고 저장합니다.

    .PARAMETER ItemId
        진단 항목 ID

    .PARAMETER ItemName
        진단 항목 이름

    .PARAMETER Status
        진단 상태 (양호/취약/수동진단/N/A)

    .PARAMETER FinalResult
        최종 결과 (GOOD/VULNERABLE/MANUAL/N/A)

    .PARAMETER InspectionSummary
        진단 요약

    .PARAMETER CommandResult
        명령 실행 결과

    .PARAMETER CommandExecuted
        실행한 명령

    .PARAMETER GuidelinePurpose
        진단 목적

    .PARAMETER GuidelineThreat
        보안 위협

    .PARAMETER GuidelineCriteriaGood
        양호 기준

    .PARAMETER GuidelineCriteriaBad
        취약 기준

    .PARAMETER GuidelineRemediation
        조치 방법

    .RETURNS
        String - TXT 파일 경로
    #>
    param(
        [string]$ItemId,
        [string]$ItemName,
        [string]$Status,
        [string]$FinalResult,
        [string]$InspectionSummary,
        [string]$CommandResult,
        [string]$CommandExecuted,
        [string]$GuidelinePurpose,
        [string]$GuidelineThreat,
        [string]$GuidelineCriteriaGood,
        [string]$GuidelineCriteriaBad,
        [string]$GuidelineRemediation
    )

    $paths = New-ResultFilePath -ItemId $ItemId


    $txtLines = New-TextResultContent -ItemId $ItemId `
        -ItemName $ItemName `
        -InspectionSummary $InspectionSummary `
        -CommandResult $CommandResult `
        -CommandExecuted $CommandExecuted `
        -FinalResult $FinalResult `
        -GuidelinePurpose $GuidelinePurpose `
        -GuidelineThreat $GuidelineThreat `
        -GuidelineCriteriaGood $GuidelineCriteriaGood `
        -GuidelineCriteriaBad $GuidelineCriteriaBad `
        -GuidelineRemediation $GuidelineRemediation

    # 파일 저장
    Write-CiipReportFile -Path $paths.TxtPath -Lines (ConvertTo-CiipLines ($txtLines -join [Environment]::NewLine))

    return $paths.TxtPath
}

function Save-DualResult {
    param(
        [string]$ItemId,
        [string]$ItemName,
        [string]$Status,
        [string]$FinalResult,
        [string]$InspectionSummary,
        [string]$CommandResult,
        [string]$CommandExecuted,
        [string]$GuidelinePurpose,
        [string]$GuidelineThreat,
        [string]$GuidelineCriteriaGood,
        [string]$GuidelineCriteriaBad,
        [string]$GuidelineRemediation,
        [string]$ScriptDir = $SCRIPT_DIR
    )

    # Preserve the legacy fallback for items that have not opted into command logging.
    $logging = $null -ne $script:CiipCommands
    if (!$script:CiipWorkspaceFailed -and $ItemId -like 'WEB-*' -and $env:OS -eq 'Windows_NT') {
        try {
            if ($logging) {
                $webService = Invoke-CiipCommand { Get-Service -Name W3SVC -ErrorAction Stop }
            } else {
                $CommandExecuted += "; Get-Service -Name W3SVC -ErrorAction Stop"
                $webService = Get-Service -Name W3SVC -ErrorAction Stop
            }
            $CommandResult += "`n- 서비스 상태: W3SVC $($webService.Status)"
        } catch { $CommandResult += "`n- 서비스 상태: W3SVC 확인 불가" }
    }
    Stop-CiipWorkspace
    if ($logging) {
        if ($script:CiipCommands.Count) {
            $CommandExecuted = $script:CiipCommands -join "`n"
            $raw = $script:CiipOutputs -join "`n`n"
        } else {
            $reason = $CommandExecuted -replace '^실행 없음:\s*', ''
            if (!$reason) { $reason = '자동 수집 미수행' }
            $raw = "(실행한 명령 없음: $reason)"
            $CommandExecuted = ''
        }
        $CommandResult += "`n`n[원본 출력]`n$raw"
    }

    $inspectionId = [guid]::NewGuid().ToString("N")
    $previousInspectionId = $null
    $previous = Get-PreviousInspectionId $ScriptDir $ItemId (Get-Hostname)
    # Windows PowerShell 5.1 serializes the no-output sentinel as an empty JSON object.
    if (![string]::IsNullOrEmpty([string]$previous)) { $previousInspectionId = [string]$previous }
    $operatorStatementStatus = ""
    $operatorStatement = ""
    if ($FinalResult -eq "MANUAL" -and -not (Test-RunallMode)) {
        if (!$script:EvidenceInputEnded) {
            try {
                $lines = New-CiipTextBlock $ItemId $ItemName $InspectionSummary $FinalResult `
                    $CommandResult $CommandExecuted $CiipReportTarget '' '' $GuidelinePurpose `
                    $GuidelineThreat $GuidelineCriteriaGood $GuidelineCriteriaBad $GuidelineRemediation
                Show-CiipQuestionBlock (ConvertTo-CiipLines ($lines -join [Environment]::NewLine)) $script:CiipPriorPreview
            } catch { }
            $operatorStatement = Read-OperatorStatement $ItemId $InspectionSummary
        }
        $operatorStatementStatus = Get-CiipStatementStatus -Statement $operatorStatement
    }

    # Run-all 모드: JSON만 stdout로 출력
    if (Test-RunallMode) {
        $jsonContent = Generate-JsonContent -ItemId $ItemId `
            -ItemName $ItemName `
            -Status $Status `
            -FinalResult $FinalResult `
            -InspectionSummary $InspectionSummary `
            -CommandResult $CommandResult `
            -CommandExecuted $CommandExecuted `
            -GuidelinePurpose $GuidelinePurpose `
            -GuidelineThreat $GuidelineThreat `
            -GuidelineCriteriaGood $GuidelineCriteriaGood `
            -GuidelineCriteriaBad $GuidelineCriteriaBad `
            -GuidelineRemediation $GuidelineRemediation

        Write-Output $jsonContent
        return
    }

    # TXT가 완성된 뒤에만 JSON을 이력에 추가한다.
    $report = @{
        ItemId = $ItemId
        ItemName = $ItemName
        Status = $Status
        FinalResult = $FinalResult
        InspectionSummary = $InspectionSummary
        CommandResult = $CommandResult
        CommandExecuted = $CommandExecuted
        GuidelinePurpose = $GuidelinePurpose
        GuidelineThreat = $GuidelineThreat
        GuidelineCriteriaGood = $GuidelineCriteriaGood
        GuidelineCriteriaBad = $GuidelineCriteriaBad
        GuidelineRemediation = $GuidelineRemediation
    }
    $txtPath = Save-TextResult @report
    try {
        $jsonPath = Save-JsonResult @report
    } catch {
        Remove-Item -LiteralPath $txtPath -ErrorAction SilentlyContinue
        throw
    }

    try { Write-Host -NoNewline ([IO.File]::ReadAllText($txtPath)) } catch { }
    return @{
        JsonPath = $jsonPath
        TxtPath = $txtPath
    }
}

function New-TextResultContent {
    <#
    .SYNOPSIS
        TXT 결과 내용 생성 (개별 실행 모드용)

    .DESCRIPTION
        Appendix C 형식에 맞는 TXT 결과 내용을 생성합니다.
        모든 PowerShell 진단 스크립트가 동일한 형식을 사용하도록 보장합니다.

    .PARAMETER ItemId
        진단 항목 ID (예: "W-01", "WEB-04")

    .PARAMETER ItemName
        진단 항목 이름

    .PARAMETER InspectionSummary
        진단 요약

    .PARAMETER CommandResult
        명령 실행 결과

    .PARAMETER CommandExecuted
        실행한 명령

    .PARAMETER FinalResult
        최종 결과 (GOOD/VULNERABLE/MANUAL/N/A)

    .PARAMETER GuidelinePurpose
        진단 목적

    .PARAMETER GuidelineThreat
        보안 위협

    .PARAMETER GuidelineCriteriaGood
        양호 기준

    .PARAMETER GuidelineCriteriaBad
        취약 기준

    .PARAMETER GuidelineRemediation
        조치 방법

    .RETURNS
        String[] - TXT 라인 배열

    .EXAMPLE
        $txtLines = New-TextResultContent -ItemId "W-01" -ItemName "Administrator계정이름변경" ...
    #>
    param(
        [string]$ItemId,
        [string]$ItemName,
        [string]$InspectionSummary,
        [string]$CommandResult,
        [string]$CommandExecuted,
        [string]$FinalResult,
        [string]$GuidelinePurpose,
        [string]$GuidelineThreat,
        [string]$GuidelineCriteriaGood,
        [string]$GuidelineCriteriaBad,
        [string]$GuidelineRemediation
    )

    $platform = switch -Regex ($ItemId) {
        '^WEB-' { '웹서버: IIS'; break }
        '^D-' { 'DBMS: MSSQL'; break }
        '^PC?-' { 'PC: Windows'; break }
        default { 'Windows 서버: Windows' }
    }
    $categoryLabel, $platformLabel = $platform -split ': ', 2
    '=' * 78
    'KISA-CIIP-2026 Vulnerability Assessment Scripts'
    'Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.'
    '=' * 78
    ''
    '=' * 65
    'KISA 취약점 진단 시스템 - 항목 진단 결과'
    '=' * 65
    ''
    "카테고리: $categoryLabel"
    "플랫폼: $platformLabel"
    "진단 시간: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
    "호스트네임: $(Get-Hostname)"
    ''
    New-CiipTextBlock $ItemId $ItemName $InspectionSummary $FinalResult `
        $CommandResult $CommandExecuted $CiipReportTarget $operatorStatementStatus `
        $operatorStatement $GuidelinePurpose $GuidelineThreat $GuidelineCriteriaGood `
        $GuidelineCriteriaBad $GuidelineRemediation
}
