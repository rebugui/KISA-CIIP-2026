#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-02
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : 데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용
# @Description : DBMS에 존재하는 계정 중 DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재하는지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================


set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_approved_account_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH login_accounts AS (
    -- 11g에는 ORACLE_MAINTAINED가 없어 하위 조회의 이름이 compat 열로 해석된다.
    SELECT a.username,
           CASE WHEN a.account_status LIKE '%LOCKED%' AND a.account_status NOT LIKE '%LOCKED(TIMED)%' THEN 1 END AS locked
    FROM sys.dba_users a
    CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
    WHERE (a.account_status NOT LIKE '%LOCKED%' OR a.account_status LIKE '%LOCKED(TIMED)%'
           OR EXISTS (SELECT 1 FROM sys.dba_users
                      WHERE username = a.username AND ORACLE_MAINTAINED = 'N'))
      AND NVL(a.authentication_type, 'NONE') <> 'NONE'
)
SELECT 'CIIP:D02:COUNT:' || COUNT(*) || ':END' FROM login_accounts
UNION ALL
SELECT 'CIIP:D02:ACCOUNT:' || username || ':END' FROM login_accounts
UNION ALL
SELECT 'CIIP:D02:LOCKED:' || username || ':END' FROM login_accounts WHERE locked = 1
UNION ALL
SELECT 'CIIP:D02:LEGACY:END' FROM (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE EXISTS (SELECT 1 FROM SYS.dba_users WHERE username = 'SYS' AND ORACLE_MAINTAINED = 'N');
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-02
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_approved_account_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-02"
ITEM_NAME="데이터베이스의 불필요 계정을 제거하거나, 잠금 설정 후 사용"
SEVERITY="상"

GUIDELINE_PURPOSE="불필요한 계정 존재 유무를 점검하여 불필요한 계정 정보(비밀번호)의 유출 시 발생할 수 있는 비인가자의 DB 접근에 대비되어 있는지 확인하기 위함"
GUIDELINE_THREAT="DB 관리나 운용에 사용하지 않는 불필요한 계정이 존재할 경우, 비인가자가 불필요한 계정을 이용하여 DB에 접근하여 데이터를 열람, 삭제, 수정할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="계정 정보를 확인하여 불필요한 계정이 없는 경우"
GUIDELINE_CRITERIA_BAD="인가되지 않은 계정, 퇴직자 계정, 테스트 계정 등 불필요한 계정이 존재하는 경우"
GUIDELINE_REMEDIATION="계정별 용도를 파악한 후 불필요한 계정 삭제"

# The approved file lists one exact Oracle username per line for this service.
diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_ACCOUNTS:-}" snapshot
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_approved_account_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    if [[ ! -f "$approval" || ! -r "$approval" ]]; then
        command_none "조회에 필요한 계정 승인 목록을 읽을 수 없음"
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
