# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-27
# ============================================================================
# [점검 항목 상세]
# @ID          : WEB-23
# @Category    : Web Server
# @Platform    : IIS (Windows Server)
# @Severity    : 중
# @Title       : LDAP 알고리즘 적절하게 구성
# @Description : LDAP 연결 시 취약한 알고리즘 사용 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

$ErrorActionPreference = 'Stop'

# lib 로드
$SCRIPT_DIR = Split-Path -Parent $MyInvocation.MyCommand.Path
. (Join-Path $PSScriptRoot "lib/item-report.ps1")
Start-CiipCommandLog



$ITEM_ID = "WEB-23"
$ITEM_NAME = "LDAP 알고리즘 적절하게 구성"

$finalResult = "MANUAL"
$status = "수동진단"
$summary = "가이드의 제품 예시만으로 적용 제외를 확정할 수 없습니다. LDAP 또는 외부 인증 연계 사용 여부와 인증 제공자의 비밀번호 검증·저장 알고리즘을 확인하세요. TLS 전송 암호화와 비밀번호 해시 알고리즘은 별도 증적이 필요합니다. 자동 수집 증적이 없어 수동 확인이 필요합니다."
$commandExecuted = "실행 없음: LDAP 연계 및 인증 제공자 설정 수동 확인 필요"
$commandOutput = "- LDAP 연계 여부: 확인 불가`n- 비밀번호 검증·저장 알고리즘: 확인 불가"

$purpose = 'LDAP 연결 시 안전한 비밀번호 다이제스트 알고리즘을 사용하여 비밀번호 평문 전송 시 발생할 수 있는 스니핑 등의 공격에 대비하기 위함'
$threat = '취약한 다이제스트 알고리즘을 사용하는 경우 공격자의 스니핑, 무차별 공격 등을 통해 인증 정보가 노출될 위험이 존재함'
$criteria_good = 'LDAP 연결 인증 시 안전한 비밀번호 다이제스트 알고리즘을 사용하는 경우'
$criteria_bad = 'LDAP 연결 인증 시 안전한 비밀번호 다이제스트 알고리즘을 사용하지 않는 경우'
$remediation = 'LDAP 연결 인증 시 SHA-256 이상의 알고리즘을 사용하도록 설정'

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
