#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 중
# @Title       : 인가되지 않은 GRANTOPTION 사용 제한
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
    CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
    WHERE p.owner NOT IN ('SYS', 'MDSYS', 'ORDPLUGINS', 'ORDSYS', 'SYSTEM', 'WMSYS', 'SDB', 'LBACSYS')
      AND NOT (
          EXISTS (SELECT 1 FROM SYS.dba_users
                  WHERE username = p.owner AND ORACLE_MAINTAINED = 'Y')
          AND (p.grantee = 'PUBLIC' OR EXISTS (
              SELECT 1 FROM SYS.dba_users
              WHERE username = p.grantee AND ORACLE_MAINTAINED = 'Y'))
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
SELECT 'CIIP:D21:ACCOUNT:' || grantee || ':END' FROM direct_grantees
UNION ALL
SELECT 'CIIP:D21:LEGACY:END' FROM (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE EXISTS (SELECT 1 FROM SYS.dba_users WHERE username = 'SYS' AND ORACLE_MAINTAINED = 'N');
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

ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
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
    [[ -f "$approval" && -r "$approval" ]] || approval=""
    if snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_grant_option_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" "" 1
            return
        fi
    else
        command_none "재부여 권한 조회용 임시 파일 생성 실패"
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
