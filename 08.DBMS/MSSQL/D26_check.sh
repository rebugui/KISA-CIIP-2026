#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-26
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
# @Description : 보안 감사 로그 기록 및 관리를 통한 추적성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-26"

ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
SEVERITY="상"
GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

mssql_item_sql() {
    cat <<'SQL'
IF IS_SRVROLEMEMBER('sysadmin') = 1
        SELECT CONCAT('CIIP:D26:', COUNT(*), ':',
            COUNT(CASE WHEN audit.is_state_enabled = 1 THEN 1 END), ':',
            COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1 THEN 1 END),
            ':', (SELECT COUNT(*) FROM sys.server_audit_specifications AS spec
                JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
                JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
                WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1),
            ':', (SELECT COUNT(*) FROM sys.database_audit_specifications AS spec
                JOIN sys.server_audits AS target ON target.audit_guid = spec.audit_guid
                JOIN sys.dm_server_audit_status AS active ON active.audit_id = target.audit_id
                WHERE spec.is_state_enabled = 1 AND target.is_state_enabled = 1 AND active.status = 1),
            ':', COUNT(CASE WHEN audit.is_state_enabled = 1 AND runtime.status = 1
                AND audit.predicate IS NOT NULL THEN 1 END),
            ':END')
        FROM sys.server_audits AS audit
        LEFT JOIN sys.dm_server_audit_status AS runtime ON runtime.audit_id = audit.audit_id;
SQL
}

diagnose() {
    local database="${1:-${CIIP_MSSQL_DATABASE:-master}}" state evidence=""
    local summary="대상 SQL Server의 감사 설정과 실행 상태를 조회할 수 없습니다."

    if state="$(query_mssql_catalog "$(mssql_item_sql)" "$database")" &&
       [[ "$state" =~ ^CIIP:D26:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) enabled=$((10#${BASH_REMATCH[2]}))
        local started=$((10#${BASH_REMATCH[3]})) filtered=$((10#${BASH_REMATCH[6]}))
        if (( filtered <= started && started <= enabled && enabled <= total )); then
            evidence="- SQL Server Audit 구성: ${total}개"$'\n'"- 활성화: ${enabled}개"$'\n'"- 실행 중: ${started}개"
            evidence+=$'\n'"- 실행 대상에 연결된 활성 서버 감사 사양: ${BASH_REMATCH[4]}개"$'\n'"- 선택한 DB의 활성 감사 사양: ${BASH_REMATCH[5]}개"
            evidence+=$'\n'"- 실행 중 필터 적용 감사: ${filtered}개"
            summary="감사 사양과 실제 기록을 기관 정책의 이벤트, 보존 기간, 접근 권한과 대조하세요. 다른 데이터베이스는 CIIP_MSSQL_DATABASE 또는 첫 번째 인수로 지정해 조회하세요."
            if (( started == 0 )); then
                summary="실행 중인 SQL Server Audit이 없습니다. 기관 정책에 따라 다른 감사 수단의 실제 기록 여부와 적용 상태를 확인하세요."
            fi
        fi
    fi

    mssql_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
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
