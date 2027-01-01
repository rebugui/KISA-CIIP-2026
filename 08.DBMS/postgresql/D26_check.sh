#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-26
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정
# @Description : 보안 감사 로그 기록 및 관리를 통한 추적성 확보
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-26"

ITEM_NAME="데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정"
SEVERITY="상"
GUIDELINE_PURPOSE="데이터, 로그, 응용 프로그램에 대한 감사 기록 정책을 수립하고 적용하여 데이터베이스에 문제 발생 시 원활하게 대응하기 위함"
GUIDELINE_THREAT="감사 기록 정책이 설정되어 있지 않을 경우, 데이터베이스에 문제 발생 시 원인을 규명할 수 있는 자료가 존재하지 않아 이에 대한 대처 및 개선 방안 수립이 어려워 장기적으로 심각한 보안 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBMS의 감사 로그 저장 정책이 수립되어 있으며, 정책 설정이 적용된 경우"
GUIDELINE_CRITERIA_BAD="DBMS에 대한 감사 로그 저장을 하지 않거나, 정책 설정이 적용되지 않은 경우"
GUIDELINE_REMEDIATION="DBMS에 대한 감사 로그 저장 정책 수립, 적용"

pg_item_query() {
    printf '%s\n' "SELECT 'CIIP:D26:' || statement.setting || ':' ||
        current_setting('logging_collector') || ':' ||
        CASE WHEN current_setting('pgaudit.log', true) IS NULL THEN 'absent'
             WHEN NOT EXISTS (
                 SELECT 1 FROM pg_catalog.pg_settings WHERE name = 'pgaudit.log'
             ) THEN 'unverified'
             WHEN lower(trim(current_setting('pgaudit.log', true))) IN ('', 'none') THEN 'none'
             ELSE 'configured' END || ':' || statement.source || ':END'
        FROM pg_catalog.pg_settings AS statement WHERE statement.name = 'log_statement';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local required="${CIIP_POSTGRESQL_REQUIRED_LOG_STATEMENT:-}" state current collector audit setting_source
    local database="${CIIP_POSTGRESQL_AUDIT_DATABASE:-postgres}"
    local result="MANUAL" status="수동진단" evidence="- 감사·로그 설정: 확인 불가"
    local summary="실행 중인 PostgreSQL의 감사·로그 설정을 조회할 수 있는지 확인하세요."
    local state_pattern='^CIIP:D26:(none|ddl|mod|all):(on|off):(absent|unverified|none|configured):([a-z][a-z ]{0,31}):END$'
    local query="$(pg_item_query)"
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    # PGDATABASE supplies a database name without -d conninfo expansion.
    if state="$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" -XAt -w -v ON_ERROR_STOP=1 \
        "${connection[@]}" -c "$query" </dev/null 2>/dev/null)" &&
        [[ "$state" =~ $state_pattern ]]; then
        current="${BASH_REMATCH[1]}"
        collector="${BASH_REMATCH[2]}"
        audit="${BASH_REMATCH[3]}"
        setting_source="${BASH_REMATCH[4]}"
        evidence="- log_statement: ${current}"$'\n'"- log_statement 적용 출처: ${setting_source}"
        evidence+=$'\n'"- logging_collector: ${collector}"$'\n'"- pgaudit.log: ${audit}"
        summary="선택한 데이터베이스와 접속 역할의 유효 설정, 실제 감사 기록, 저장 위치 및 보관 기간을 기관 기준과 대조하세요."
        if [[ -n "$required" ]]; then
            local shown
            ciip_display_name shown "$required"
            evidence+=$'\n'"- 기관 필수 log_statement: $shown"
            case "$required" in
                none|ddl|mod|all) ;;
                *) evidence+=" (형식 오류)" ;;
            esac
        fi
        case "$required:$current" in
            ddl:none|mod:none|mod:ddl|all:none|all:ddl|all:mod)
                case "$setting_source" in
                    default|"configuration file"|"command line"|"environment variable"|database|user|"database user"|global)
                        result="VULNERABLE" status="취약"
                        summary="선택한 데이터베이스와 접속 역할의 PostgreSQL 기본 log_statement 값이 해당 설정에 대한 기관의 필수 기준에 미달합니다."
                        ;;
                    *)
                        summary="현재 세션의 log_statement 값이 기관 기준에 미달합니다. 접속 옵션과 세션 변경을 제거한 새 연결에서 데이터베이스·역할 기본값을 확인하세요."
                        ;;
                esac
                ;;
        esac
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
