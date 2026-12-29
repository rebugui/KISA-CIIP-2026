#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 하
# @Title       : AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-17"
ITEM_NAME="AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
SEVERITY="하"

# 가이드라인 정보
GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D17:',
            COUNT(CASE WHEN permission_name = 'VIEW SERVER SECURITY AUDIT' THEN 1 END), ':',
            COUNT(CASE WHEN permission_name = 'CONTROL SERVER' THEN 1 END), ':',
            COUNT(CASE WHEN permission_name = 'ALTER ANY SERVER AUDIT' THEN 1 END), ':',
            COUNT(CASE WHEN principal.type = 'R' THEN 1 END), ':END')
        FROM sys.server_permissions AS permission
        JOIN sys.server_principals AS principal ON principal.principal_id = permission.grantee_principal_id
        WHERE permission.class = 100 AND permission.state IN ('G','W')
          AND permission.permission_name IN ('VIEW SERVER SECURITY AUDIT', 'CONTROL SERVER', 'ALTER ANY SERVER AUDIT');
SQL
}

diagnose() {
    local state evidence=""
    local summary="대상 인스턴스의 감사 관련 서버 권한을 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D17:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        evidence="- VIEW SERVER SECURITY AUDIT 직접 부여: ${BASH_REMATCH[1]}건"$'\n'"- CONTROL SERVER 직접 부여: ${BASH_REMATCH[2]}건"
        evidence+=$'\n'"- ALTER ANY SERVER AUDIT 직접 부여: ${BASH_REMATCH[3]}건"$'\n'"- 서버 역할에 부여한 권한: ${BASH_REMATCH[4]}건"
        summary="감사 데이터 읽기·변경 권한의 직접 부여와 역할 상속, 데이터베이스 감사 사양 및 감사 저장소 접근 권한을 승인된 관리자 목록과 대조하세요."
    fi

    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
