#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-20
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 하
# @Title       : 인가되지않은Object Owner의제한
# @Description : 인가되지않은Object Owner의제한 관리를 통한 DBMS 보안 강화
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-20"
ITEM_NAME="인가되지않은Object Owner의제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Object Owner가 비인가자에게 존재하고 있는 경우 중요 데이터에 대한 무단 접근이 가능하여 데이터의 일관성 및 무결성을 해치는 위험이 발생할 수 있으므로 비인가된 계정의 Object Owner를 제한하여 내부 및 외부의 보안 위협을 최소화하기 위함"
GUIDELINE_THREAT="Object Owner는 SYS, SYSTEM과 같은 데이터베이스 관리자 계정과 응용 프로그램의 관리자 계정에만 존재하여야 하며, 일반 계정이 존재할 경우 공격자가 이를 이용하여 Object의 수정, 삭제가 가능하므로 중요 정보의 유출 및 변경의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="ObjectOwner가 SYS,SYSTEM, 관리자 계정 등으로 제한된 경우"
GUIDELINE_CRITERIA_BAD="ObjectOwner가 일반 사용자에게도 존재하는 경우"
GUIDELINE_REMEDIATION="Object Owner를 SYS, SYSTEM, 관리자 계정으로 제한 설정"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D20:', COUNT(*), ':',
            COUNT(CASE WHEN COALESCE(object.principal_id, schema_owner.principal_id)
                            <> DATABASE_PRINCIPAL_ID(N'dbo') THEN 1 END), ':END')
        FROM sys.objects AS object
        JOIN sys.schemas AS schema_owner ON schema_owner.schema_id = object.schema_id
        WHERE object.is_ms_shipped = 0;
SQL
}

diagnose() {
    local database="${1:-${CIIP_MSSQL_DATABASE:-master}}" state evidence=""
    local summary="대상 데이터베이스의 실효 개체 소유자를 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)" "$database")" &&
       [[ "$state" =~ ^CIIP:D20:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) non_dbo=$((10#${BASH_REMATCH[2]}))
        if (( non_dbo <= total )); then
            evidence="선택한 데이터베이스의 사용자 개체 ${total}개, 실효 소유자가 dbo 이외인 개체 ${non_dbo}개"
            summary="선택한 데이터베이스의 개체 및 스키마 소유자를 승인된 목록과 대조하세요. 다른 데이터베이스는 CIIP_MSSQL_DATABASE 또는 첫 번째 인수로 지정해 각각 조회하세요."
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "read-only SQL Server effective object ownership" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose "$@"
