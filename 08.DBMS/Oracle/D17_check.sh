#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 하
# @Title       : AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : Audit Table 접근권한이 DBA 계정으로 제한되어 있는지 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_audit_access_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH audit_objects AS (
    SELECT DISTINCT owner, object_name
    FROM SYS.dba_objects
    WHERE (owner IN ('SYS', 'SYSTEM') AND object_name IN ('AUD$', 'FGA_LOG$', 'UNIFIED_AUDIT_TRAIL', 'DBA_AUDIT_TRAIL', 'DBA_FGA_AUDIT_TRAIL'))
       OR (owner = 'AUDSYS' AND object_name = 'AUD$UNIFIED')
), audit_grants AS (
    SELECT p.grantee
    FROM SYS.dba_tab_privs p
    JOIN audit_objects a ON a.owner = p.owner AND a.object_name = p.table_name
    UNION
    SELECT p.grantee
    FROM SYS.dba_col_privs p
    JOIN audit_objects a ON a.owner = p.owner AND a.object_name = p.table_name
    UNION
    SELECT grantee FROM SYS.dba_sys_privs WHERE privilege = 'SELECT ANY DICTIONARY'
    UNION
    SELECT 'AUDIT_VIEWER' FROM SYS.DUAL
    UNION
    SELECT 'AUDIT_ADMIN' FROM SYS.DUAL
), role_recipients AS (
    SELECT grantee
    FROM SYS.dba_role_privs
    START WITH granted_role IN (SELECT grantee FROM audit_grants)
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
), principals AS (
    SELECT owner AS principal FROM audit_objects
    UNION
    SELECT grantee FROM audit_grants WHERE grantee NOT IN ('AUDIT_VIEWER', 'AUDIT_ADMIN')
    UNION
    SELECT grantee FROM role_recipients
), review_scope AS (
    SELECT principal
    FROM principals p
    CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
    WHERE p.principal IN ('SYS', 'SYSTEM', 'AUDSYS', 'PUBLIC')
       OR (NOT EXISTS (SELECT 1 FROM SYS.dba_users WHERE username = p.principal AND ORACLE_MAINTAINED = 'Y')
           AND NOT EXISTS (SELECT 1 FROM SYS.dba_roles WHERE role = p.principal AND ORACLE_MAINTAINED = 'Y'))
)
SELECT 'CIIP:D17:COUNT:' || COUNT(*) || ':END' FROM review_scope
UNION ALL
SELECT 'CIIP:D17:ACCOUNT:' || principal || ':END' FROM review_scope
UNION ALL
SELECT 'CIIP:D17:LEGACY:END' FROM (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE EXISTS (SELECT 1 FROM SYS.dba_users WHERE username = 'SYS' AND ORACLE_MAINTAINED = 'N');
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-17
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_audit_access_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-17"
ITEM_NAME="AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_AUDIT_ACCOUNTS:-}" snapshot
    if [[ -f "$approval" && -r "$approval" ]] && snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_audit_access_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    if [[ ! -f "$approval" || ! -r "$approval" ]]; then
        command_none "감사 저장소 접근 승인 목록을 읽을 수 없음"
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
