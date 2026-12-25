#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-10
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 원격에서 DB 서버로의 접속 제한
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-10"
ITEM_NAME="원격에서 DB 서버로의 접속 제한"
SEVERITY="상"

GUIDELINE_PURPOSE="지정된 IP 주소만 DB 서버에 접근 가능하도록 설정되어 있는지 점검하여 비인가자의 DB 서버 접근을 원천적으로 차단하고자함"
GUIDELINE_THREAT="DB 서버 접속 시 IP 주소 제한이 적용되지 않은 경우 비인가자가 내·외부 망 위치에 상관없이 DB 서버에 접근할 수 있는 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한한 경우"
GUIDELINE_CRITERIA_BAD="DB 서버에 지정된 IP 주소에서만 접근 가능하도록 제한하지 않은 경우"
GUIDELINE_REMEDIATION="DB 서버에 대해 지정된 IP 주소에서만 접근 가능하도록 설정"

pg_item_query() {
    printf '%s\n' "WITH listeners AS (
        SELECT lower(btrim(value)) AS address
        FROM unnest(string_to_array(current_setting('listen_addresses'), ',')) AS a(value)
    )
    SELECT 'CIIP:D10:' || CASE WHEN NOT EXISTS (
        SELECT 1 FROM listeners
        WHERE address NOT IN ('', 'localhost')
          AND address !~ '^127([.](25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$'
          AND address !~ '^(0{1,4}:){7}0{0,3}1$'
          AND NOT (
              address ~ '^(0{1,4}(:0{1,4})*)?::(0{1,4}:)*0{0,3}1$'
              AND length(address) - length(replace(address, ':', '')) <= 7
          )
    ) THEN 'LOCAL' ELSE 'REMOTE' END || ':END';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local state
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 PostgreSQL 서버의 실행 중인 listen_addresses 설정을 확인하세요."
    # IPv6 loopback can be fully written out or compress one or more zero groups.
    local query="$(pg_item_query)"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -d postgres -c "$query" </dev/null 2>/dev/null)"; then
        case "$state" in
            CIIP:D10:LOCAL:END)
                result="GOOD" status="양호"
                evidence="로컬 소켓 또는 루프백만 수신하도록 구성"
                summary="실행 중인 PostgreSQL의 수신 설정이 로컬 접속으로 제한됩니다."
                ;;
            CIIP:D10:REMOTE:END)
                evidence="비루프백 주소가 포함된 수신 설정"
                summary="적용 중인 pg_hba 규칙과 방화벽에서 기관의 허용 IP만 접속 가능한지 확인하세요."
                ;;
        esac
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "read-only PostgreSQL effective listen_addresses" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
