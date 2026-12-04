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
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 기본계정의 비밀번호, 정책 등을 변경하여 사용
# @Description : DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_default_credential_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH defaults AS (
    SELECT u.account_status
    FROM sys.dba_users_with_defpwd d
    LEFT JOIN sys.dba_users u ON u.username = d.username
), status_counts AS (
    SELECT COUNT(CASE WHEN account_status IS NOT NULL
                           AND NOT REGEXP_LIKE(account_status, '(^| & )LOCKED( & |$)')
                      THEN 1 END) AS unlocked,
           COUNT(*) - COUNT(account_status) AS unknown
    FROM defaults
)
SELECT 'CIIP:D01:' ||
       CASE
           WHEN unlocked > 0 THEN 'DEFAULT'
           WHEN unknown = 0
                AND EXISTS (SELECT 1 FROM sys.dba_users WHERE username = 'SYSTEM') THEN 'SAFE'
           ELSE 'UNKNOWN'
       END || ':END'
FROM status_counts;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-01
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_default_credential_inventory
    exit 0
fi

ITEM_ID="D-01"
ITEM_NAME="기본계정의 비밀번호, 정책 등을 변경하여 사용"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="DBMS 기본 계정의 초기 비밀번호 및 권한 정책 변경 사용 유무를 점검하여 비인가자의 초기 비밀번호 대입 공격을 차단하고 있는지 확인하기 위함"
GUIDELINE_THREAT="DBMS 기본 계정 초기 비밀번호 및 권한 정책을 변경하지 않을 경우 비인가자가 인터넷 통해 DBMS 기본 계정의 초기 비밀번호를 획득하여 초기 비밀번호를 그대로 사용하고 있는 DB에 접근하여 기본 계정에 부여된 권한의 취약점을 이용하여 DB 정보를 유출할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="기본 계정의 초기 비밀번호를 변경하거나 잠금 설정한 경우"
GUIDELINE_CRITERIA_BAD="기본 계정의 초기 비밀번호를 변경하지 않거나 잠금 설정을 하지 않은 경우"
GUIDELINE_REMEDIATION="기본(관리자)계정의 초기 비밀번호 및 권한 정책 변경"

diagnose() {
    local output setting
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스에서 기본 비밀번호 계정과 잠금 상태을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_default_credential_inventory)"; then
        setting="$(awk '/^CIIP:D01:/{print}' <<< "$output")"
        case "$setting" in
            CIIP:D01:SAFE:END)
                result="GOOD" status="양호" evidence="잠금이 유지되지 않는 초기 비밀번호 계정 없음"
                summary="Oracle 카탈로그에서 초기 비밀번호를 사용하면서 영구 잠금되지 않은 계정이 확인되지 않았습니다."
                ;;
            CIIP:D01:DEFAULT:END)
                result="VULNERABLE" status="취약" evidence="잠금이 유지되지 않는 초기 비밀번호 계정 확인"
                summary="초기 비밀번호를 유지하면서 영구 잠금되지 않은 계정이 있습니다."
                ;;
        esac
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle default credentials and account lock state" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
