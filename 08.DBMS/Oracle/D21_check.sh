#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 인가되지않은GRANTOPTION사용제한
# @Description : 일반 사용자에게 WITH GRANT OPTION 부여 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_grant_option_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH object_grants AS (
    SELECT owner, grantee FROM SYS.dba_tab_privs WHERE grantable = 'YES'
    UNION
    SELECT owner, grantee FROM SYS.dba_col_privs WHERE grantable = 'YES'
), direct_grantees AS (
    SELECT DISTINCT p.grantee
    FROM object_grants p
    WHERE p.owner NOT IN ('SYS', 'MDSYS', 'ORDPLUGINS', 'ORDSYS', 'SYSTEM', 'WMSYS', 'SDB', 'LBACSYS')
      AND NOT EXISTS (
          SELECT 1 FROM SYS.dba_users u
          WHERE u.username = p.owner AND u.oracle_maintained = 'Y'
      )
      AND (p.grantee = 'PUBLIC' OR (
          NOT EXISTS (SELECT 1 FROM SYS.dba_roles r WHERE r.role = p.grantee)
          AND NOT EXISTS (
              SELECT 1 FROM SYS.dba_role_privs r
              WHERE r.grantee = p.grantee AND r.granted_role = 'DBA'
          )
      ))
)
SELECT 'CIIP:D21:COUNT:' || COUNT(*) || ':END' FROM direct_grantees
UNION ALL
SELECT 'CIIP:D21:ACCOUNT:' || grantee || ':END' FROM direct_grantees;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-21
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_grant_option_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-21"

ITEM_NAME="인가되지 않은 GRANT OPTION 사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

# Oracle 연결 정보 초기화 (fallback if library not loaded)
ORACLE_USER="${ORACLE_USER:-system}"
ORACLE_PASSWORD="${ORACLE_PASSWORD:-manager}"
ORACLE_HOST="${ORACLE_HOST:-localhost}"
ORACLE_PORT="${ORACLE_PORT:-1521}"
ORACLE_SID="${ORACLE_SID:-ORCL}"
ORACLE_SYSDBA="${ORACLE_SYSDBA:-sys as sysdba}"

diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_GRANT_OPTION:-}" snapshot
    if [[ -f "$approval" && -r "$approval" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_oracle_sql query_grant_option_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
