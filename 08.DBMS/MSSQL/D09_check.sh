#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-09
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 중
# @Title       : 일정횟수의로그인실패시이에대한잠금정책설정
# @Description : 보안 감사 로그 기록 및 관리를 통한 추적성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-09"
ITEM_NAME="일정횟수의로그인실패시이에대한잠금정책설정"
SEVERITY="중"

GUIDELINE_PURPOSE="일정 횟수의 로그인 실패 시 계정 잠금 정책을 설정하여 비인가자의 자동화된 무차별 대입 공격, 사전 대입 공격 등을 통한 사용자 계정 비밀번호 유출을 방지하기 위함"
GUIDELINE_THREAT="일정한 횟수의 로그인 실패 횟수를 설정하여 제한하지 않으면 자동화된 방법으로 계정 및 비밀번호를 획득하여 데이터베이스에 접근하여 정보가 유출될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="로그인 시도 횟수를 제한하는 값을 설정한 경우"
GUIDELINE_CRITERIA_BAD="로그인 시도 횟수를 제한하는 값을 설정하지 않은 경우"
GUIDELINE_REMEDIATION="로그인 시도 횟수 제한 값 설정"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D09:', COUNT(*), ':',
               COUNT(CASE WHEN is_policy_checked = 0 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
SQL
}

diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 SQL Server에서 활성 로그인의 정책 검사 설정과 계정 잠금 기준을 확인하세요."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D09:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) bypass=$((10#${BASH_REMATCH[2]}))
        if (( bypass <= total )); then
            evidence="활성 SQL 로그인 ${total}개, 비밀번호 정책 검사 비활성 ${bypass}개"
            if (( bypass )); then
                result="VULNERABLE" status="취약"
                summary="SQL Server 비밀번호 정책 검사를 적용하지 않는 활성 로그인이 있습니다."
            else
                summary="적용 중인 인증 정책에서 실패 허용 횟수와 실제 계정 잠금 동작을 확인하세요."
            fi
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server login policy flags" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
