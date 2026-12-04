#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-01
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL (Running on Linux/Unix)
# @Severity    : 상 (High)
# @Title       : 기본계정의 비밀번호, 정책 등을 변경하여 사용
# @Description : DBMS 초기 설치 시 생성되는 기본 계정(sa 등)의 기본 비밀번호
#                변경 여부 및 기본 권한 정책의 적절성을 점검합니다.
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-01"
ITEM_NAME="기본계정의 비밀번호, 정책 등을 변경하여 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

mssql_item_sql() {
    cat <<'SQL'
SELECT 'CIIP:D01:' +
        CASE WHEN is_disabled = 1 THEN 'DISABLED'
             WHEN is_policy_checked = 0 THEN 'ACTIVE_POLICY_OFF'
             ELSE 'ACTIVE' END + ':END'
        FROM sys.sql_logins WHERE principal_id = 1 AND sid = 0x01;
SQL
}

diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 SQL Server의 기본 관리자 계정 상태를 조회할 수 있는지 확인하세요."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")"; then
        case "$state" in
            CIIP:D01:DISABLED:END)
                result="GOOD" status="양호" evidence="기본 SQL 관리자 로그인 비활성"
                summary="기본 SQL 관리자 계정이 비활성화되어 있습니다."
                ;;
            CIIP:D01:ACTIVE:END|CIIP:D01:ACTIVE_POLICY_OFF:END)
                evidence="기본 SQL 관리자 로그인 활성"
                if [[ "$state" == CIIP:D01:ACTIVE_POLICY_OFF:END ]]; then evidence+=" / 비밀번호 정책 검사 비활성"; fi
                summary="초기 비밀번호 변경 이력과 기본 관리자 계정 사용 정책을 확인하세요."
                ;;
        esac
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only SQL Server default administrator login state" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
