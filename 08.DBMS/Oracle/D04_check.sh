#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-04
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : DBMS 진단 항목 D-04
# @Description : DBMS 진단 항목 D-04 관련 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_admin_grant_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH grants AS (
    SELECT username || '|SYSTEM:SYSDBA' AS entry
    FROM v$pwfile_users
    WHERE sysdba = 'TRUE' AND username <> 'INTERNAL'
    UNION
    SELECT grantee || '|SYSTEM:' || privilege
    FROM dba_sys_privs
    WHERE admin_option = 'YES'
    UNION
    SELECT grantee || '|ROLE:DBA'
    FROM dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
)
SELECT 'CIIP:D04:COUNT:' || COUNT(*) || ':END' FROM grants
UNION ALL
SELECT 'CIIP:D04:GRANT:' || entry || ':END' FROM grants;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-04
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_admin_grant_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-04"
ITEM_NAME="데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용"
SEVERITY="상"

GUIDELINE_PURPOSE="관리자 권한이 필요한 계정과 그룹에만 관리자 권한을 부여하였는지 점검하여 관리자 권한의 남용을 방지하여 계정 유출로 인한 비인가자의 DB 접근 가능성을 최소화하고자함"
GUIDELINE_THREAT="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한을 부여하지 않으면 관리자 권한이 부여된 계정이 비인가자에게 유출될 경우 DB에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한이 부여된 경우"
GUIDELINE_CRITERIA_BAD="관리자 권한이 필요 없는 계정 및 그룹에 관리자 권한이 부여된 경우"
GUIDELINE_REMEDIATION="관리자 권한이 필요한 계정 및 그룹에만 관리자 권한 부여"

# The approved file lists one exact principal and privilege per line for this service.
diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_ADMIN_GRANTS:-}" snapshot
    if [[ -f "$approval" && -r "$approval" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_oracle_sql query_admin_grant_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" "SYS|SYSTEM:SYSDBA"
            return
        fi
    fi
    diagnose_dbms_account_inventory "" "$approval" "SYS|SYSTEM:SYSDBA"
)

diagnose
