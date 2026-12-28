# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-24
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 별도의 업로드 경로 사용 및 권한 설정
# @Description : X-Frame-Options HTTP 헤더를 설정하여 Clickjacking 공격을 방지합니다. X-Frame-Options 헤더 미설정 시 공격자가 피해자 사이트를 iframe으로 로드하여 Clickjacking 공격이 가능합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")



$ITEM_ID = "WEB-24"
$ITEM_NAME = "별도의 업로드 경로 사용 및 권한 설정"

Write-Host "진단 항목: $ITEM_ID - $ITEM_NAME"

# Specify the effective paths for the application being inspected.
$finalResult = "MANUAL"
$status = "수동진단"
$summary = "적용 중인 경로를 CIIP_IIS_UPLOAD_DIR 및 CIIP_IIS_DOCUMENT_ROOT에 지정하세요."
$commandExecuted = '실행 없음: CIIP_IIS_UPLOAD_DIR, CIIP_IIS_DOCUMENT_ROOT 미지정'
$queried = @()
$commandOutput = ""
try {
    $paths = foreach ($value in @($env:CIIP_IIS_UPLOAD_DIR, $env:CIIP_IIS_DOCUMENT_ROOT)) {
        if ($value -notmatch '^[A-Za-z]:[\\/]') { throw '로컬 절대 경로 두 개가 필요합니다.' }
        $queried += "Get-Item -LiteralPath '$value' -Force"; $commandExecuted = $queried -join '; '
        $dir = Get-Item -LiteralPath $value -Force -ErrorAction Stop
        if ($dir -isnot [System.IO.DirectoryInfo]) { throw '디렉터리를 확인할 수 없습니다.' }
        for ($parent = $dir; $parent; $parent = $parent.Parent) {
            if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw '재분석 지점의 실제 대상과 웹 매핑을 확인하세요.'
            }
        }
        $dir.FullName.TrimEnd('\') + '\'
    }
    $upload, $root = $paths
    if ($upload.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or
        $root.StartsWith($upload, [StringComparison]::OrdinalIgnoreCase)) {
        $finalResult = "VULNERABLE"
        $status = "취약"
        $summary = "업로드 경로와 문서 루트가 겹칩니다."
        $commandOutput = "경로 분리 여부: 미분리"
    } else {
        $commandExecuted += "; Get-Acl -LiteralPath '$upload'"
        $acl = Get-Acl -LiteralPath $upload -ErrorAction Stop
        $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $broad = @($rules | Where-Object {
            $_.IdentityReference.Value -in @('S-1-1-0','S-1-5-11','S-1-5-32-545') -and
            -not ($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)
        })
        $summary = "별도 경로의 웹 매핑과 그룹·거부 규칙을 포함한 일반 사용자의 유효 접근 권한을 확인하세요."
        $commandOutput = "경로 분리 확인, Everyone·Authenticated Users·Users의 직접 적용 ACL 규칙 수: $($broad.Count)"
        $allowsAccess = @($broad | Where-Object {
            $_.AccessControlType -eq 'Allow' -and
            ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ListDirectory)
        })
        $denials = @($rules | Where-Object { $_.AccessControlType -eq 'Deny' })
        if ($allowsAccess.Count -gt 0 -and $denials.Count -eq 0) {
            $finalResult = "VULNERABLE"
            $status = "취약"
            $summary = "일반 사용자 그룹에 업로드 디렉터리 목록 조회 권한이 부여되어 있습니다."
        }
    }
} catch {
    $commandOutput = "경로 또는 ACL 확인 필요: $_"
}

# 2. lib를 통한 결과 저장
$purpose = '웹 서버 루트 디렉터리 내 업로드 경로가 아닌 별도의 디렉터리에서 파일을 업로드할 수 있도록하여 루트 디렉터리 내 악의적인 파일 업로드 및 실행을 방지하기 위함'
$threat = '웹 서버 내 별도의 파일 업로드 경로 사용 및 적절한 권한 설정을 하지 않을 경우, 악의적인 목적을 가진 파일을 업로드하여 시스템 침투, 중요 정보 유출 및 변조 등의 침해 사고의 가능성이 있음'
$criteria_good = '별도의 업로드 경로를 사용하고 일반 사용자의 접근 권한이 부여되지 않은 경우'
$criteria_bad = '별도의 업로드 경로를 사용하지 않거나, 일반 사용자의 접근 권한이 부여된 경우'
$remediation = '기본 경로가 아닌 별도의 업로드 경로를 지정하고, 해당 경로에 대한 일반 사용자의 접근 권한을 제한하도록 설정'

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
