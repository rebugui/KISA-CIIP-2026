# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-03
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 상
# @Title       : 비밀번호 파일 권한 관리
# @Description : 비밀번호 파일의 접근 권한 설정 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-03"
$ITEM_NAME = "비밀번호파일권한관리"
$SEVERITY = "상"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

function Get-IisSamPermissionResult($OwnerSid, [bool]$NullDacl, $Rules) {
    $approved = @('S-1-5-18', 'S-1-5-32-544')
    if ($NullDacl) { return 'VULNERABLE' }
    $otherGrant = $false
    $deny = $false
    $unknown = $false
    foreach ($rule in $Rules) {
        if ($rule.InheritOnly -or $rule.Mask -eq 0) { continue }
        switch ($rule.Kind) {
            'AccessAllowed' {
                if (-not $rule.Sid) { $unknown = $true }
                elseif ($rule.Sid -notin $approved) { $otherGrant = $true }
            }
            'AccessDenied' { $deny = $true }
            default { $unknown = $true }
        }
    }
    if ($otherGrant -and -not $deny -and -not $unknown) { return 'VULNERABLE' }
    if ($otherGrant -or $unknown -or $OwnerSid -notin $approved) { return 'MANUAL' }
    return 'GOOD'
}

$finalResult = 'MANUAL'
$summary = '실제 SAM 파일의 소유자와 액세스 제어 목록을 확인하세요.'
$commandOutput = 'SAM 파일 접근 권한을 확인할 수 없습니다.'
$commandExecuted = 'Get-Acl on Windows System32\config\SAM (security descriptor only)'
try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or
        ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess)) {
        throw 'Windows 네이티브 시스템 디렉터리를 확인할 수 없습니다.'
    }
    $system = [Environment]::SystemDirectory
    $config = Join-Path $system 'config'
    $path = Join-Path $config 'SAM'
    foreach ($entry in @((Split-Path $system -Parent), $system, $config, $path)) {
        $info = Get-Item -LiteralPath $entry -Force -ErrorAction Stop
        if ((([int]$info.Attributes -band [int][IO.FileAttributes]::ReparsePoint) -ne 0) -or
            ($entry -eq $path -and $info -isnot [IO.FileInfo])) { throw '로컬 SAM 실경로 확인 필요' }
    }
    $acl = Get-Acl -LiteralPath $path -ErrorAction Stop
    $raw = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
    $rules = @(
        foreach ($ace in $raw.DiscretionaryAcl) {
            [PSCustomObject]@{
                Kind = [string]$ace.AceType
                Sid = $ace.SecurityIdentifier.Value
                Mask = $ace.AccessMask
                InheritOnly = (([int]$ace.AceFlags -band [int][Security.AccessControl.AceFlags]::InheritOnly) -ne 0)
            }
        }
    )
    $finalResult = Get-IisSamPermissionResult $raw.Owner.Value ($null -eq $raw.DiscretionaryAcl) $rules
    $commandOutput = "SAM DACL 확인, ACE 수 $($rules.Count), 판정 $finalResult."
    if ($finalResult -eq 'GOOD') {
        $summary = 'SAM 파일의 접근 권한과 소유자가 SYSTEM 또는 기본 Administrators 그룹으로 제한됩니다.'
    } elseif ($finalResult -eq 'VULNERABLE') {
        $summary = 'SAM 파일에 SYSTEM 및 기본 Administrators 그룹 외의 접근 권한이 부여되어 있습니다.'
    } else {
        $summary = 'SAM 소유자, 허용 및 거부 규칙의 적용 순서 또는 특수 ACE를 확인하세요.'
    }
} catch {
    $commandOutput = "SAM 권한 조회 미완료 ($($_.Exception.GetType().Name))."
}
$status = @{GOOD='양호'; VULNERABLE='취약'; MANUAL='수동진단'}[$finalResult]

# 2. lib를 통한 결과 저장
$purpose = '비밀번호 파일의 접근 권한을 적절하게 설정하여 비인가자가 비밀번호 파일에 무단 접근 및 유출 등을 방지하기 위함'
$threat = '비밀번호 파일의 권한을 적절하게 설정하지 않은 경우, 비인가자에게 비밀번호 정보가 노출될 수 있고 웹 서버에 접속하는 등의 침해 사고가 발생할 위험이 존재함'
$criteria_good = '비밀번호 파일에 권한이 600 이하로 설정된 경우'
$criteria_bad = '비밀번호 파일에 권한이 600 초과로 설정된 경우'
$remediation = '비밀번호 파일 권한 600 이하로 설정'

Save-DualResult -ItemId $ITEM_ID `
    -ItemName $ITEM_NAME `
    -Status $status `
    -FinalResult $finalResult `
    -InspectionSummary $summary `
    -CommandResult $commandOutput `
    -CommandExecuted $commandExecuted `
    -GuidelinePurpose $purpose `
    -GuidelineThreat $threat `
    -GuidelineCriteriaGood $criteria_good `
    -GuidelineCriteriaBad $criteria_bad `
    -GuidelineRemediation $remediation `
    -ScriptDir $SCRIPT_DIR

Write-Host ""
Write-Host "진단 완료: $ITEM_ID ($finalResult)"

exit 0
