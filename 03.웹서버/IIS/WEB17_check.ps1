# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-17
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : 웹서비스가상디렉토리삭제
# @Description : 불필요한 가상 디렉터리(Virtual Directories)를 삭제하여 디렉터리 트래버설 공격 및 정보 노출을 방지합니다. 불필요한 가상 디렉터리 존재 시 공격자가 예상치 못한 경로로 접근하여 정보 유출이 가능합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
$LIB_DIR = Join-Path $SCRIPT_DIR "..\..\lib"
. "${LIB_DIR}\result_manager.ps1"

$ITEM_ID = "WEB-17"
$ITEM_NAME = "웹서비스가상디렉토리삭제"

$finalResult = "N/A"
$status = "N/A"
$summary = "KISA 가이드의 점검 대상은 Apache, Tomcat, Nginx, WebtoB입니다. IIS는 해당 항목의 적용 대상이 아닙니다."
$commandExecuted = "KISA 가이드 적용 대상"
$commandOutput = ""

$purpose = '불필요한 가상 디렉터리를 삭제하여 공격이 가능한 영역을 최소화하고 정보 노출 방지 및 권한 상승 공격 등의 위험을 제거하기 위함'
$threat = '불필요한 가상 디렉터리를 삭제하지 않은 경우, 취약한 가상 디렉터리를 통해 시스템 권한 탈취 및 시스템 구조 등의 중요 정보가 노출될 위험이 존재함'
$criteria_good = '불필요한 가상 디렉터리가 존재하지 않는 경우'
$criteria_bad = '불필요한 가상 디렉터리가 존재하는 경우'
$remediation = '불필요한 가상 디렉터리 존재 여부 점검 및 삭제하도록 설정'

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

exit 0
