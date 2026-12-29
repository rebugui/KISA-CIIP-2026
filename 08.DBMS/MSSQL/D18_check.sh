#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-18
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정
# @Description : 불필요한 계정 관리 및 권한 제어를 통한 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-18"
ITEM_NAME="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
SEVERITY="상"

# 가이드라인 정보
GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D18:',
            COUNT(CASE WHEN permission.class = 1 AND object.is_ms_shipped = 0 THEN 1 END), ':',
            COUNT(CASE WHEN permission.class = 3 THEN 1 END), ':',
            COUNT(CASE WHEN permission.class = 0 AND permission.permission_name <> 'CONNECT' THEN 1 END),
            ':END')
        FROM sys.database_permissions AS permission
        LEFT JOIN sys.objects AS object ON permission.class = 1 AND object.object_id = permission.major_id
        WHERE permission.class IN (0,1,3) AND permission.state IN ('G','W')
            AND permission.grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public');
SQL
}

diagnose() {
    local database="${1:-${CIIP_MSSQL_DATABASE:-master}}" state evidence=""
    local summary="선택한 데이터베이스에서 public의 개체 권한을 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)" "$database")" &&
       [[ "$state" =~ ^CIIP:D18:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        evidence="- public 직접 부여 사용자 개체·열: ${BASH_REMATCH[1]}건"$'\n'"- public 직접 부여 스키마: ${BASH_REMATCH[2]}건"
        evidence+=$'\n'"- public 직접 부여 데이터베이스(CONNECT 제외): ${BASH_REMATCH[3]}건"
        local display
        ciip_display_name display "$database"
        evidence+=$'\n'"- 대상 DB: $display"
        summary="선택한 데이터베이스의 public 권한을 기관 승인 목록과 대조하세요. 다른 데이터베이스는 CIIP_MSSQL_DATABASE 또는 첫 번째 인수로 지정해 조회하세요."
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

diagnose "$@"
