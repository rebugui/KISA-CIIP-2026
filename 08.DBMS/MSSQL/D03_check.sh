#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-03
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 비밀번호 사용기간 및 복잡도를 기관의 정책에 맞도록 설정
# @Description : 비밀번호 정책 및 설정 관리를 통한 무단 접근 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-03"
ITEM_NAME="비밀번호 사용기간 및 복잡도를 기관의 정책에 맞도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="비밀번호 사용 기간 및 복잡 도 설정 유무를 점검하여 비인가자의 비밀번호 추측 공격(무차별 대입 공격, 사전 대입 공격 등)에 대한 대비가 되어 있는지 확인하기 위함"
GUIDELINE_THREAT="비밀번호 사용 기간 및 복잡 도 설정이 되어 있지 않으면 비인가자가 비밀번호 추측 공격을 통해 획득한 계정의 비밀번호를 이용하여 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="기관 정책에 맞게 비밀번호 사용 기간 및 복잡 도 정책 설정"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D03:', COUNT(*), ':',
            COUNT(CASE WHEN is_policy_checked = 0 THEN 1 END), ':',
            COUNT(CASE WHEN is_expiration_checked = 0 THEN 1 END), ':END')
        FROM sys.sql_logins WHERE is_disabled = 0;
SQL
}

diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence=""
    local summary="활성 SQL 로그인 전체의 비밀번호 정책 설정을 조회할 수 있는지 확인하세요."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
        [[ "$state" =~ ^CIIP:D03:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) policy_off=$((10#${BASH_REMATCH[2]})) expiry_off=$((10#${BASH_REMATCH[3]}))
        if (( policy_off <= total && expiry_off <= total )); then
            evidence="활성 SQL 로그인 ${total}개, 정책 검사 비활성 ${policy_off}개, 만료 검사 비활성 ${expiry_off}개"
            if (( policy_off || expiry_off )); then
                result="VULNERABLE" status="취약"
                summary="비밀번호 정책 또는 만료 검사가 꺼진 활성 SQL 로그인이 있습니다."
            else
                summary="플랫폼에 실제 적용되는 복잡도·최대 사용 기간을 기관 정책과 대조하세요."
            fi
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server login password policy flags" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
