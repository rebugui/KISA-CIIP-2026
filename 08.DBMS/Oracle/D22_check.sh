#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-22
# @Category    : DBMS (Database Management System)
# @Platform    : Oracle
# @Severity    : 하
# @Title       : 데이터베이스의 자원 제한 기능을 TRUE로 설정
# @Description : RESOURCE_LIMIT를 TRUE로 설정하여 자원의 과도한 사용 방지 점검
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/oracle_review.sh" || exit 1

query_resource_limit_inventory() {
    cat <<'ORACLE_SQL'
SET HEADING OFF FEEDBACK OFF PAGESIZE 0 LINESIZE 32767
SELECT 'CIIP:D22:' ||
       CASE
           WHEN COUNT(CASE WHEN UPPER(value) = 'FALSE' THEN 1 END) > 0 THEN 'FALSE'
           WHEN COUNT(*) > 0 AND COUNT(CASE WHEN UPPER(value) = 'TRUE' THEN 1 END) = COUNT(*)
                THEN 'TRUE'
           ELSE 'UNKNOWN'
       END || ':END'
FROM SYS.GV_$SYSTEM_PARAMETER
WHERE name = 'resource_limit';
ORACLE_SQL
}

if [[ $# == 1 && $1 == --print-evidence-sql ]]; then
    oracle_export_sql D-22
    exit $?
fi
if [[ $# == 1 && $1 == --print-sql ]]; then
    query_resource_limit_inventory
    exit 0
fi

ITEM_ID="D-22"

ITEM_NAME="데이터베이스의 자원 제한 기능을 TRUE로 설정"
SEVERITY="하"

GUIDELINE_PURPOSE="RESOURCE_LIMIT 값을 TRUE로 설정하여 자원의 과도한 사용을 방지하여 데이터베이스의 안정성을 보장하고, 효율적인 자원 관리를 수행하기 위함"
GUIDELINE_THREAT="자원 제한 기능을 TRUE로 설정하지 않을 경우, 특정 사용자가 과도하게 많은 자원을 소비할 수 있으며 이로 인해 시스템에 과부하가 발생할 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="RESOURCE_LIMIT 설정이 TRUE로 되어 있는 경우"
GUIDELINE_CRITERIA_BAD="RESOURCE_LIMIT 설정이 FALSE로 되어 있는 경우"
GUIDELINE_REMEDIATION="RESOURCE_LIMIT 설정을 TRUE로 설정 변경"

# Oracle 연결 정보 초기화 (fallback if library not loaded)
ORACLE_USER="${ORACLE_USER:-system}"
ORACLE_PASSWORD="${ORACLE_PASSWORD:-}"
ORACLE_HOST="${ORACLE_HOST:-localhost}"
ORACLE_PORT="${ORACLE_PORT:-1521}"
ORACLE_SID="${ORACLE_SID:-ORCL}"
ORACLE_SYSDBA="${ORACLE_SYSDBA:-sys as sysdba}"

diagnose() {
    local output setting
    local result="MANUAL" status="수동진단" evidence="- RESOURCE_LIMIT: 확인 불가"
    local summary="대상 Oracle 서비스에서 RESOURCE_LIMIT의 유효 설정을 조회할 수 있는지 확인하세요."

    if output="$(run_oracle_sql query_resource_limit_inventory)"; then
        setting="$(awk '/^CIIP:D22:/{print}' <<< "$output")"
        case "$setting" in
            CIIP:D22:TRUE:END)
                result="GOOD" status="양호" evidence="- RESOURCE_LIMIT: 활성"
                summary="조회된 모든 인스턴스에서 RESOURCE_LIMIT이 활성화되어 있습니다."
                ;;
            CIIP:D22:FALSE:END)
                result="VULNERABLE" status="취약"
                evidence=$'- RESOURCE_LIMIT: 하나 이상의 인스턴스에서 비활성\n- 비활성 인스턴스 ID: 집계에 없어 확인 불가'
                summary="RESOURCE_LIMIT이 꺼진 인스턴스가 있습니다."
                ;;
        esac
    fi
    oracle_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
