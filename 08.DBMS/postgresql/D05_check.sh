#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-05
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 비밀번호 재사용에 대한 제약 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-05"
ITEM_NAME="비밀번호 재사용에 대한 제약 설정"
SEVERITY="중"

GUIDELINE_PURPOSE="비밀번호 재사용 제약 설정 적용 여부를 점검하여 비밀번호 변경 시 이전 비밀번호 재사용을 제약하여 형식적인 비밀번호 변경을 원천적으로 차단하기 위함"
GUIDELINE_THREAT="비밀번호 재사용 제약 설정이 적용되어 있지 않을 경우 비밀번호 변경 전 사용했던 비밀번호를 재사용함으로써 비인가자의 계정 비밀번호 추측 공격에 대한 시간을 더 많이 허용하여 비밀번호 유출 위험이 증가함"
GUIDELINE_CRITERIA_GOOD="비밀번호 재사용 제한 설정을 적용한 경우"
GUIDELINE_CRITERIA_BAD="비밀번호 재사용 제한 설정을 적용하지 않은 경우"
GUIDELINE_REMEDIATION="PASSWORD _REUSE _TIME, PASSWORD _REUSE _MAX 파라미터 설정"

diagnose() {
    echo "진단 항목: ${ITEM_ID} - ${ITEM_NAME}" >&2

    local diagnosis_result="MANUAL"
    local status="수동진단"
    local inspection_summary="PostgreSQL 비밀번호 강도 검사만으로 재사용 제한을 확인할 수 없습니다. 계정별 인증 방식과 비밀번호를 관리하는 시스템의 재사용 제한 설정을 기관 정책과 대조하세요."
    local command_result="- 미확인 자료: 계정별 인증 방식, 재사용 제한 횟수 또는 기간, 적용 대상과 예외 승인 내역"
    command_none "계정별 인증 시스템의 재사용 제한 정책 대조 필요"
    local command_executed=""

    catalog_save_result "${ITEM_ID}" "${ITEM_NAME}" "${status}" "${diagnosis_result}" "${inspection_summary}" "${command_result}" "${command_executed}" "${GUIDELINE_PURPOSE}" "${GUIDELINE_THREAT}" "${GUIDELINE_CRITERIA_GOOD}" "${GUIDELINE_CRITERIA_BAD}" "${GUIDELINE_REMEDIATION}"
    verify_result_saved "${ITEM_ID}"

    return 0
}

main() {
    diagnose
}

if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
    main "$@"
fi
