#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-23
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : xp_cmdshell 사용 제한
# @Description : xp_cmdshell의 실행 설정과 public 권한 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-23"

ITEM_NAME="xp_cmdshell 사용 제한"
SEVERITY="상"
GUIDELINE_PURPOSE="불필요하게 활성화되어 있는 xp_cmdshell를 제한하여 공격자의 무단 접근 및 악성 코드의 실행 위험을 감소시키기 위함"
GUIDELINE_THREAT="해킹 툴에서 자주 이용되고 있으며, 권한 상승이나 데이터 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="xp_cmdshell이 비활성화되어 있거나, 활성화되어 있으면 다음의 조건을 모두 만족하는 경우 1. public의 실행(Execute)권한이 부여되어 있지 않은 경우 2. 서비스 계정(애플리케이션 연동)에 sysadmin 권한이 부여되어 있지 않은 경우"
GUIDELINE_CRITERIA_BAD="xp_cmdshell이 활성화되어 있고, 양호의 조건을 만족하지 않는 경우"
GUIDELINE_REMEDIATION="xp_cmdshell 설정 값을 0 또는 False로 설정"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D23:', CONVERT(int, value_in_use), ':',
            CASE WHEN EXISTS (
                SELECT 1 FROM sys.database_permissions
                WHERE class = 1 AND major_id = OBJECT_ID(N'sys.xp_cmdshell')
                    AND grantee_principal_id = DATABASE_PRINCIPAL_ID(N'public')
                    AND permission_name = 'EXECUTE' AND state IN ('G','W')
            ) THEN 1 ELSE 0 END, ':END')
        FROM sys.configurations WHERE name = 'xp_cmdshell';
SQL
}

diagnose() {
    local state evidence=""
    local result="MANUAL" status="수동진단"
    local summary="대상 인스턴스의 xp_cmdshell 실행 설정과 권한을 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D23:([01]):([01]):END$ ]]; then
        local enabled="${BASH_REMATCH[1]}" public_grant="${BASH_REMATCH[2]}"
        local -a configuration=("비활성" "활성") grant_state=("없음" "있음")
        evidence="- xp_cmdshell 실행 설정: ${configuration[enabled]}"$'\n'"- public 직접 실행 권한: ${grant_state[public_grant]}"
        summary="xp_cmdshell이 활성화되어 있습니다. 상속된 public 실행 권한과 애플리케이션 연동 계정의 sysadmin 권한을 확인하세요."
        if [[ "$enabled" == 0 ]]; then
            result="GOOD" status="양호"
            summary="xp_cmdshell의 실행 설정이 비활성화되어 있습니다."
        elif [[ "$public_grant" == 1 ]]; then
            result="VULNERABLE" status="취약"
            summary="xp_cmdshell이 활성화되어 있고 public에 직접 실행 권한을 부여했습니다."
        fi
    fi
    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
