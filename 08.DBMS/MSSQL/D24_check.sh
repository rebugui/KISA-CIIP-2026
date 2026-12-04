#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-24
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : Registry Procedure 권한 제한
# @Description : 레지스트리 관련 시스템 확장 저장 프로시저의 권한 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-24"

ITEM_NAME="Registry Procedure 권한 제한"
SEVERITY="상"
GUIDELINE_PURPOSE="불필요한 RegistryProcedure의 권한 설정을 확인하고 제한하여 시스템의 보안 및 안정성을 강화하기 위함"
GUIDELINE_THREAT="불필요한 레지스트리 접근 권한이 제한되지 않는 경우, 공격자가 시스템을 변경하거나 악성 소프트웨어를 설치하여 권한 상승, 데이터 유출, 시스템 장애를 발생시킬 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="제한이 필요한 시스템 확장 저장 프로 시저들이 DBA 외 guest/public에게 부여되지 않은 경우"
GUIDELINE_CRITERIA_BAD="제한이 필요한 시스템 확장 저장 프로 시저들이 DBA 외 guest/public에게 부여된 경우"
GUIDELINE_REMEDIATION="guest/public에게 부여된 시스템 확장 저장 프로 시저 권한 제거"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        WITH registry AS (
            SELECT object_id FROM sys.system_objects
            WHERE type = 'X' AND (name LIKE 'xp[_]reg%' OR name LIKE 'xp[_]instance[_]reg%')
        )
        SELECT CONCAT('CIIP:D24:', (SELECT COUNT(*) FROM registry), ':', COUNT(*), ':END')
        FROM registry
        JOIN sys.database_permissions AS permission ON permission.major_id = registry.object_id
        WHERE permission.class = 1 AND permission.permission_name = 'EXECUTE'
            AND permission.state IN ('G','W') AND permission.grantee_principal_id IN
            (DATABASE_PRINCIPAL_ID(N'guest'), DATABASE_PRINCIPAL_ID(N'public'));
SQL
}

diagnose() {
    local state evidence=""
    local summary="master의 레지스트리 관련 시스템 확장 저장 프로시저와 권한을 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D24:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        evidence="master 레지스트리 관련 확장 저장 프로시저 ${BASH_REMATCH[1]}개, guest·public 직접 실행 권한 ${BASH_REMATCH[2]}건"
        summary="제한 대상 프로시저 목록을 검토하고 guest·public의 직접 및 상속 실행 권한을 확인하세요."
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "read-only SQL Server registry procedure grants" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
