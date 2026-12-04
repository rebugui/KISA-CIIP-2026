#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-19
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 상
# @Title       : OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정
# @Description : OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_os_auth_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
WITH settings AS (
    SELECT i.inst_id, i.version, p.name, UPPER(p.value) AS value
    FROM SYS.GV_$INSTANCE i
    LEFT JOIN SYS.GV_$SYSTEM_PARAMETER p ON p.inst_id = i.inst_id
        AND p.name IN ('os_roles', 'remote_os_roles', 'remote_os_authent')
), instance_status AS (
    SELECT inst_id,
           CASE
               WHEN COUNT(CASE WHEN value = 'TRUE' THEN 1 END) > 0 THEN 'ENABLED'
               WHEN COUNT(DISTINCT CASE WHEN name IN ('os_roles', 'remote_os_roles')
                                        AND value = 'FALSE' THEN name END) = 2
                AND (COUNT(CASE WHEN name = 'remote_os_authent' AND value = 'FALSE' THEN 1 END) = 1
                     OR (COUNT(CASE WHEN name = 'remote_os_authent' THEN 1 END) = 0
                         AND TO_NUMBER(REGEXP_SUBSTR(MAX(version), '^[0-9]+')) >= 21))
                   THEN 'DISABLED'
               ELSE 'UNKNOWN'
           END AS status
    FROM settings
    GROUP BY inst_id
)
SELECT 'CIIP:D19:' ||
       CASE
           WHEN COUNT(CASE WHEN status = 'ENABLED' THEN 1 END) > 0 THEN 'ENABLED'
           WHEN COUNT(*) > 0 AND COUNT(CASE WHEN status = 'DISABLED' THEN 1 END) = COUNT(*)
               THEN 'DISABLED'
           ELSE 'UNKNOWN'
       END || ':END'
FROM instance_status;
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-19
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_os_auth_inventory
    exit 0
fi

ITEM_ID="D-19"

ITEM_NAME="OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES의 설정을 점검하여 비인가자들의 데이터베이스 접근을 막고 데이터베이스 관리자에 의한 사용자 Role 설정이 가능하게 하기 위함"
GUIDELINE_THREAT="OS_ROLES가 TRUE로 설정된 경우, 데이터베이스 접근 제어로 컨트롤되지 않는 OS 그룹에 의해 GRANT된 권한이 허락되어 악의적인 사용자가 시스템 권한을 악용할 위험이 존재 REMOTE_OS_ROLES가 TRUE로 설정된 경우, 원격 사용자가 OS의 다른 사용자로 속여 데이터베이스에 접근할 수 있으므로 중요 정보에 대한 무단 접근 및 권한 상승의 위험이 존재함 REMOTE_OS_AUTHENT가 TRUE로 설정된 경우, 신뢰하는 원격 호스트에서 인증 절차 없이 데이터베이스에 접속할 수 있으므로 중요 정보의 유출 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정이 FALSE로 설정된 경우"
GUIDELINE_CRITERIA_BAD="OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정 중 하나 이상이 TRUE인 경우"
GUIDELINE_REMEDIATION="OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES 설정을 FALSE로 변경"

# Oracle 연결 정보 초기화 (fallback if library not loaded)
ORACLE_USER="${ORACLE_USER:-system}"
ORACLE_PASSWORD="${ORACLE_PASSWORD:-manager}"
ORACLE_HOST="${ORACLE_HOST:-localhost}"
ORACLE_PORT="${ORACLE_PORT:-1521}"
ORACLE_SID="${ORACLE_SID:-ORCL}"
ORACLE_SYSDBA="${ORACLE_SYSDBA:-sys as sysdba}"

diagnose() {
    local output setting
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 Oracle 서비스에서 OS_ROLES, REMOTE_OS_ROLES, REMOTE_OS_AUTHENT의 유효 설정을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_os_auth_inventory)"; then
        setting="$(awk '/^CIIP:D19:/{print}' <<< "$output")"
        case "$setting" in
            CIIP:D19:DISABLED:END)
                result="GOOD" status="양호" evidence="적용 대상 OS 인증·역할 옵션 비활성"
                summary="조회된 모든 인스턴스의 적용 대상 OS 인증·역할 옵션이 비활성화되어 있습니다."
                ;;
            CIIP:D19:ENABLED:END)
                result="VULNERABLE" status="취약" evidence="활성 OS 인증·역할 옵션 확인"
                summary="OS 인증·역할 관련 옵션이 활성화된 인스턴스가 있습니다."
                ;;
        esac
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only Oracle effective operating system authentication and roles" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
