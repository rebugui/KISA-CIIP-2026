#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-20
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 하
# @Title       : 인가되지 않은 Object Owner의 제한
# @Description : Object Owner가 SYS, SYSTEM, 관리자 계정 등으로 제한 여부 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_object_owner_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH dba_holders AS (
    SELECT grantee FROM SYS.dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
), object_owners AS (
    SELECT DISTINCT o.owner
    FROM SYS.dba_objects o
    CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
    WHERE o.owner IN ('SYS', 'SYSTEM')
       OR (o.owner <> 'PUBLIC'
           AND EXISTS (SELECT 1 FROM SYS.dba_objects m
                       WHERE m.owner = o.owner AND ORACLE_MAINTAINED <> 'Y')
           -- DBA 역할 보유 계정은 관리자 계정이므로 위반 대상에서 뺀다.
           AND o.owner NOT IN (SELECT grantee FROM dba_holders))
)
SELECT 'CIIP:D20:COUNT:' || COUNT(*) || ':END' FROM object_owners
UNION ALL
SELECT 'CIIP:D20:ACCOUNT:' || owner || ':END' FROM object_owners
UNION ALL
SELECT 'CIIP:D20:LEGACY:END' FROM (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE EXISTS (SELECT 1 FROM SYS.dba_objects WHERE owner = 'SYS' AND object_name = 'DUAL' AND ORACLE_MAINTAINED = 'N');
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-20
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_object_owner_inventory
    exit 0
fi

# Use a framed catalog export and an operator-approved account list.
# Optional anchors are separated by newlines when a catalog requires several.


ITEM_ID="D-20"

ITEM_NAME="인가되지 않은 Object Owner의 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"

# Oracle 연결 정보 초기화 (fallback if library not loaded)
ORACLE_USER="${ORACLE_USER:-system}"
ORACLE_PASSWORD="${ORACLE_PASSWORD:-manager}"
ORACLE_HOST="${ORACLE_HOST:-localhost}"
ORACLE_PORT="${ORACLE_PORT:-1521}"
ORACLE_SID="${ORACLE_SID:-ORCL}"
ORACLE_SYSDBA="${ORACLE_SYSDBA:-sys as sysdba}"

diagnose() (
    local approval="${CIIP_ORACLE_APPROVED_OBJECT_OWNERS:-}" snapshot
    if [[ -f "$approval" && -r "$approval" ]] && snapshot="$(mktemp)"; then
        trap "$(printf 'rm -f -- %q' "$snapshot")" EXIT
        if run_oracle_sql query_object_owner_inventory > "$snapshot"; then
            diagnose_dbms_account_inventory "$snapshot" "$approval" ""
            return
        fi
    fi
    if [[ ! -f "$approval" || ! -r "$approval" ]]; then
        command_none "객체 소유자 승인 목록을 읽을 수 없음"
    fi
    diagnose_dbms_account_inventory "" "$approval" ""
)

diagnose
