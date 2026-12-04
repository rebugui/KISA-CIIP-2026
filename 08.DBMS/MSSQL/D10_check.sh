#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : MSSQL
# @Severity    : 상
# @Title       : 원격에서DB서버로의접속제한
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mssql.sh" || exit 1



ITEM_ID="D-10"
ITEM_NAME="원격에서DB서버로의접속제한"
SEVERITY="상"

GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

mssql_item_sql() {
    cat <<'SQL'
SELECT CONCAT('CIIP:D10:', COUNT(*), ':',
        COUNT(CASE WHEN ip_address IN ('0.0.0.0', '::') THEN 1 END), ':END')
        FROM sys.dm_tcp_listener_states WHERE type = 0 AND state = 0;
SQL
}

diagnose() {
    local state evidence=""
    local summary="리스너를 확인할 수 없습니다. 연결 및 서버 상태 조회 권한을 확인한 뒤 승인된 원격 IP와 실제 접근제어 정책을 대조하세요."

    if state="$(query_mssql_catalog "$(mssql_item_sql)")" &&
       [[ "$state" =~ ^CIIP:D10:([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
        local total=$((10#${BASH_REMATCH[1]})) wildcard=$((10#${BASH_REMATCH[2]}))
        if (( wildcard <= total )); then
            evidence="활성 T-SQL TCP 리스너 ${total}개, 전체 인터페이스 바인딩 ${wildcard}개"
            summary="리스너와 연결되는 실제 경로의 호스트 방화벽 및 네트워크 정책을 승인된 원격 IP 목록과 대조하세요."
        fi
    fi
    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "수동진단" "MANUAL" "$summary" "$evidence" \
        "read-only SQL Server TCP listener state" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

if [[ "${1:-}" == --print-evidence-sql || "${1:-}" == --print-sql ]]; then
    mssql_print_evidence_sql "$ITEM_ID"
    exit
fi

diagnose
