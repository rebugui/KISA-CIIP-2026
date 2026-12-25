#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
# @Description : DBA 권한이 없는 사용자의 시스템 테이블 접근 권한 확인
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_system_object_grants() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH dba_grantees AS (
    SELECT grantee
    FROM SYS.dba_role_privs
    START WITH granted_role = 'DBA'
    CONNECT BY NOCYCLE PRIOR grantee = granted_role
)
SELECT 'CIIP:D11:' || COUNT(*) || ':END'
FROM SYS.dba_tab_privs
CROSS JOIN (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE (owner = 'SYS' OR table_name LIKE 'DBA!_%' ESCAPE '!')
  AND privilege <> 'EXECUTE'
  AND grantee NOT IN (
      'PUBLIC', 'AQ_ADMINISTRATOR_ROLE', 'AQ_USER_ROLE', 'AURORA$JIS$UTILITY$',
      'OSE$HTTP$ADMIN', 'TRACESVR', 'CTXSYS', 'DBA', 'DELETE_CATALOG_ROLE',
      'EXECUTE_CATALOG_ROLE', 'EXP_FULL_DATABASE', 'GATHER_SYSTEM_STATISTICS',
      'HS_ADMIN_ROLE', 'IMP_FULL_DATABASE', 'LOGSTDBY_ADMINISTRATOR', 'MDSYS',
      'ODM', 'OEM_MONITOR', 'OLAPSYS', 'ORDSYS', 'OUTLN', 'RECOVERY_CATALOG_OWNER',
      'SELECT_CATALOG_ROLE', 'SNMPAGENT', 'SYSTEM', 'WKSYS', 'WKUSER', 'WMSYS',
      'WM_ADMIN_ROLE', 'XDB', 'LBACSYS', 'PERFSTAT', 'XDBADMIN'
  )
  AND NOT EXISTS (
      SELECT 1 FROM dba_grantees WHERE dba_grantees.grantee = dba_tab_privs.grantee
  )
  AND NOT EXISTS (
      SELECT 1 FROM SYS.dba_users
      WHERE username = dba_tab_privs.grantee AND oracle_maintained = 'Y'
  )
  AND NOT EXISTS (
      SELECT 1 FROM SYS.dba_roles
      WHERE role = dba_tab_privs.grantee AND oracle_maintained = 'Y' AND role <> 'CONNECT'
  )
UNION ALL
SELECT 'CIIP:D11:LEGACY:END' FROM (SELECT 'N' AS ORACLE_MAINTAINED FROM SYS.DUAL) compat
WHERE EXISTS (SELECT 1 FROM SYS.dba_users WHERE username = 'SYS' AND ORACLE_MAINTAINED = 'N');
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-11
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_system_object_grants
    exit 0
fi

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

diagnose() {
    local output count
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스의 시스템 객체 권한을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_system_object_grants)"; then
        count="$(awk '/^CIIP:D11:/ && !/^CIIP:D11:LEGACY:END$/' <<< "$output")"
        if [[ "$count" =~ ^CIIP:D11:(0|[1-9][0-9]{0,14}):END$ ]]; then
            count="${BASH_REMATCH[1]}"
            evidence="가이드 점검 범위의 비인가 권한 부여 ${count}건"
            if [[ "$count" == 0 ]]; then
                result="GOOD" status="양호"
                summary="가이드 점검 범위에서 비인가 계정 또는 역할에 부여된 시스템 객체 권한이 없습니다."
            elif [[ $'\n'"$output"$'\n' == *$'\nCIIP:D11:LEGACY:END\n'* ]]; then
                summary="이 Oracle 버전은 내장 계정 표시(ORACLE_MAINTAINED)가 없습니다. 권한 보유자가 내장 계정인지 확인하세요."
            else
                result="VULNERABLE" status="취약"
                summary="가이드 점검 범위에서 비인가 계정 또는 역할에 부여된 시스템 객체 권한이 확인되었습니다."
            fi
        fi
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle system object grants inventory" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
