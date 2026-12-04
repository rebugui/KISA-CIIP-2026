#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
# @Description : DBA 권한이 없는 사용자의 시스템 테이블 접근 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LIB_DIR="${SCRIPT_DIR}/../../lib"

source "${LIB_DIR}/common.sh"
source "${LIB_DIR}/result_manager.sh"
source "${LIB_DIR}/oracle_catalog.sh"

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

diagnose() {
    local output count
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스의 시스템 객체 권한을 조회할 수 있는지 확인하세요."

    if output="$(query_oracle_catalog "${SCRIPT_DIR}/system_object_grants.sql")"; then
        count="$(awk '/^CIIP:D11:/{print}' <<< "$output")"
        if [[ "$count" =~ ^CIIP:D11:(0|[1-9][0-9]{0,14}):END$ ]]; then
            count="${BASH_REMATCH[1]}"
            evidence="가이드 점검 범위의 비인가 권한 부여 ${count}건"
            if [[ "$count" == 0 ]]; then
                result="GOOD" status="양호"
                summary="가이드 점검 범위에서 비인가 계정 또는 역할에 부여된 시스템 객체 권한이 없습니다."
            else
                result="VULNERABLE" status="취약"
                summary="가이드 점검 범위에서 비인가 계정 또는 역할에 부여된 시스템 객체 권한이 확인되었습니다."
            fi
        fi
    fi
    save_dual_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle system object grants inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
