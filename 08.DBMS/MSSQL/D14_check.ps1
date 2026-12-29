# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-14
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Windows)
# @Severity    : 중
# @Title       : 데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $SCRIPT_DIR 'lib/mssql_catalog.ps1')
. (Join-Path $SCRIPT_DIR 'lib/item-report.ps1')
Start-CiipCommandLog
Initialize-CiipMssqlReport 'master'

# Parameters
$ITEM_ID = "D-14"
$ITEM_NAME = "데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정"
$SEVERITY = "중"
$CATEGORY = "3.파일관리"

# run_all 모드가 아닐 때만 진단 정보 출력
if (-not (Test-RunallMode)) {
    Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"
    Write-Host "카테고리: $CATEGORY"
}

# GUIDELINE 정보
$purpose = '데이터베이스의 주요 파일에 관리자를 제외한 일반 사용자의 파일 수정 권한을 제거함으로써 비인가자에 의한 DBMS 주요 파일 변경이나 삭제를 방지하고 주요 정보 유출을 방지할 수 있음'
$threat = '데이터베이스 주요 파일에 비인가자가 접근하여 수정 및 삭제 시 데이터베이스 운영에 장애가 발생할 수 있으며 계정 비밀번호 정보 등 중요 정보의 유출 위험이 존재함'
$criteria_good = '주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거한 경우'
$criteria_bad = '주요 설정 파일 및 디렉터리의 권한 설정 시 일반 사용자의 수정 권한을 제거하지 않은 경우'
$remediation = '주요 설정 파일 및 디렉터리의 권한 설정 변경'

$diagnosis_result = "MANUAL"
$status = "수동진단"
$inspection_summary = "실제 SQL Server 주요 파일과 상위 디렉터리 및 레지스트리의 ACL을 확인하고 일반 사용자의 수정 권한을 검토하세요."
$commandExecuted = ""
if (!(Test-CiipMssqlLocalEvidenceTarget)) {
    $diagnosis_result = 'MANUAL'
    $status = '수동진단'
    $inspection_summary = '대상 SQL Server의 Windows 호스트에서 이 항목을 실행하세요.'
    $command_result = '- 원격 대상 Windows 호스트 ACL: 확인 불가'
    $commandExecuted = '실행 없음: 로컬 서버가 점검 대상과 다름'
} else {
    $resultDetails = @()
    $paths = @($args)

    if ($paths.Count -eq 0) {
        # The instance registry contains the active master and error-log paths, including custom installations.
        try {
            $localInstance = Get-CiipMssqlLocalInstance
            $instanceName = ($localInstance -split '\\')[-1]
            if ($instanceName -eq $env:COMPUTERNAME) { $instanceName = 'MSSQLSERVER' }
            $instances = Invoke-CiipCommand { Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction Stop } -Fields $instanceName
            $instanceId = $instances.PSObject.Properties[$instanceName].Value
            if ($instanceId -and $instanceId -match '^[A-Za-z0-9_.-]+$') {
                $key = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instanceId\MSSQLServer\Parameters"
                $display = "Get-ItemProperty -LiteralPath $(ConvertTo-CiipArgument $key) -ErrorAction Stop"
                try {
                    $parameters = Get-ItemProperty -LiteralPath $key -ErrorAction Stop
                } catch {
                    Add-CiipCommandResult -Display $display -Value $null -Errors $_
                    throw
                }
                # Limit only the report copy. Keep the original registry object for path selection.
                $fields = @($parameters.PSObject.Properties.Name | Where-Object { $_ -like 'SQLArg*' })
                if (!$fields.Count) { $fields = @('SQLArg*') }
                Add-CiipCommandResult -Display $display -Value $parameters -Fields $fields
                $last = $script:CiipOutputs.Count - 1
                $script:CiipOutputs[$last] = $script:CiipOutputs[$last].Replace(
                    "(표시 속성: $($fields -join ', '))", '(표시 속성: SQLArg*)')
                $paths = @($parameters.PSObject.Properties |
                    Where-Object { $_.Name -match '^SQLArg[0-9]+$' -and $_.Value -match '^-[del].+' } |
                    ForEach-Object { $_.Value.Substring(2).Trim('"') } |
                    Where-Object {
                        $candidatePath = $_
                        Invoke-CiipCommand { Test-Path -LiteralPath $candidatePath } -Display "Test-Path -LiteralPath $(ConvertTo-CiipArgument $candidatePath)"
                    })
                $dataFiles = @($paths | Where-Object { $_ -match '\.mdf$' } |
                    ForEach-Object { Split-Path -Parent $_ } | Select-Object -Unique |
                    ForEach-Object {
                        $directoryPath = $_
                        Invoke-CiipCommand { Get-ChildItem -LiteralPath $directoryPath -File -ErrorAction SilentlyContinue } -Display "Get-ChildItem -LiteralPath $(ConvertTo-CiipArgument $directoryPath) -File -ErrorAction SilentlyContinue" |
                        Where-Object { $_.Extension -in '.mdf', '.ndf', '.ldf' } |
                        Select-Object -ExpandProperty FullName })
                $paths = @($paths + $dataFiles | Select-Object -Unique)
            }
        } catch {
            # An unavailable registry or instance leaves this check for manual path selection.
        }
    }

    # General groups must not change the main files. 0x10000 and up are delete, permission and ownership changes.
    $generalSids = @('S-1-1-0', 'S-1-5-4', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-32-546')
    $generalNames = @('Everyone', 'BUILTIN\Users', 'BUILTIN\Guests', 'NT AUTHORITY\Authenticated Users',
        'NT AUTHORITY\INTERACTIVE', 'NT AUTHORITY\ANONYMOUS LOGON')
    $violations = @()
    $checkedPaths = @{}
    foreach ($path in $paths) {
        try {
            $item = Invoke-CiipCommand { Get-Item -LiteralPath $path -ErrorAction Stop } -Display "Get-Item -LiteralPath $(ConvertTo-CiipArgument $path) -ErrorAction Stop"
            $parent = Split-Path -Parent $item.FullName
        }
        catch {
            $resultDetails += "- 경로 확인 실패: $path"
            continue
        }

        foreach ($candidate in @($item.FullName, $parent)) {
            if (-not $candidate -or $checkedPaths.ContainsKey($candidate)) { continue }
            $checkedPaths[$candidate] = $true
            try {
                $acl = Invoke-CiipCommand { Get-Acl -LiteralPath $candidate -ErrorAction Stop } -Display "Get-Acl -LiteralPath $(ConvertTo-CiipArgument $candidate) -ErrorAction Stop"
                $resultDetails += "- ${candidate} 소유자: $($acl.Owner)"
                # Creating a folder inside the parent directory does not change the files being checked.
                $changeMask = [long]0x500D0042
                if ($candidate -eq $item.FullName) { $changeMask = $changeMask -bor 4 }
                $writers = @()
                $denied = $false
                foreach ($rule in $acl.Access) {
                    $inheritOnly = ("$($rule.PropagationFlags)" -split ',\s*') -contains 'InheritOnly'
                    if (!$inheritOnly -and ([long][Security.AccessControl.FileSystemRights]$rule.FileSystemRights -band $changeMask)) {
                        if ("$($rule.AccessControlType)" -eq 'Deny') { $denied = $true }
                        else {
                            $sid = "$($rule.IdentityReference)"
                            try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
                            if ($sid -in $generalSids -or $sid -in $generalNames -or $sid -match '\AS-1-5-21-[0-9-]+-51[34]\z') {
                                $writers += "$($rule.IdentityReference)"
                            }
                        }
                    }
                    $inheritance = if ($rule.IsInherited) { '상속' } else { '직접 설정' }
                    $resultDetails += "- $($rule.IdentityReference): $($rule.AccessControlType), $($rule.FileSystemRights), $inheritance"
                }
                # A deny rule can cancel the permission, so only undisputed rules decide the result.
                if ($writers.Count -and !$denied) { $violations += "- 일반 사용자 수정 가능: ${candidate} ($(($writers | Select-Object -Unique) -join ', '))" }
            }
            catch {
                $resultDetails += "- ACL 조회 실패: $candidate"
            }
        }
    }
    if ($violations.Count) {
        $diagnosis_result = 'VULNERABLE'
        $status = '취약'
        $inspection_summary = "SQL Server 주요 파일 또는 디렉터리 $($violations.Count)곳에 일반 사용자의 수정 권한이 있습니다."
        $resultDetails = $violations + $resultDetails
    }
    if ($paths.Count -eq 0) {
        $resultDetails += '- SQL Server 주요 파일 경로: 확인 불가'
        $inspection_summary = "점검 파일을 찾지 못했습니다. 실제 SQL Server 주요 파일 또는 디렉터리 경로를 인수로 지정하세요."
    }
    $command_result = $resultDetails -join "`n"
}

Save-CiipMssqlResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $diagnosis_result `
    -InspectionSummary $inspection_summary `
    -CommandResult $command_result `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($diagnosis_result)"

exit 0
