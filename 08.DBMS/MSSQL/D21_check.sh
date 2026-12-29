#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 중
# @Title       : 인가되지 않은 GRANTOPTION 사용 제한
# @Description : 역할을 거치지 않은 권한 위임 여부 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-21"

ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D21:',
            (SELECT COUNT(*) FROM sys.server_permissions AS permission
             JOIN sys.server_principals AS grantee
                ON grantee.principal_id = permission.grantee_principal_id
             WHERE permission.state = 'W' AND grantee.type <> 'R'), ':',
            (SELECT COUNT(*) FROM sys.database_permissions AS permission
             JOIN sys.database_principals AS grantee
                ON grantee.principal_id = permission.grantee_principal_id
             WHERE permission.state = 'W' AND grantee.type <> 'R'), ':END');
SQL
}

diagnose() {
    local database="${1:-${CIIP_MSSQL_DATABASE:-master}}" state evidence=""
    local result="MANUAL" status="수동진단"
    local summary="대상 SQL Server의 권한 위임 설정을 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)" "$database")" &&
       [[ "$state" =~ ^CIIP:D21:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        evidence="- 역할 외 직접 WITH GRANT OPTION 부여(서버): ${BASH_REMATCH[1]}건"$'\n'"- 역할 외 직접 WITH GRANT OPTION 부여(선택한 데이터베이스): ${BASH_REMATCH[2]}건"
        summary="역할 외 주체에 직접 부여한 WITH GRANT OPTION이 없습니다. 다른 데이터베이스는 CIIP_MSSQL_DATABASE 또는 첫 번째 인수로 지정해 각각 조회하세요."
        if (( 10#${BASH_REMATCH[1]} + 10#${BASH_REMATCH[2]} > 0 )); then
            result="VULNERABLE" status="취약"
            summary="역할이 아닌 주체에 직접 부여한 WITH GRANT OPTION이 있습니다."
        fi
    fi

    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose "$@"
