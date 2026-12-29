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


# Counts of the rules that let remote hosts in: total, rules that are not one IP
# address, unreadable rules, and whether a file changed after the last load.
hba_scope() {
    local query="WITH rules AS (
            SELECT error, type, lower(address) AS address, netmask, auth_method,
                coalesce(to_jsonb(r)->>'file_name', current_setting('hba_file')) AS path
            FROM pg_catalog.pg_hba_file_rules AS r
        ), remote AS (
            SELECT address, netmask FROM rules
            WHERE error IS NULL AND type LIKE 'host%' AND auth_method <> 'reject'
              AND NOT (address ~ '^127[.]' AND netmask LIKE '255.%') AND NOT (address = '::1' AND netmask !~ '[^f:]')
        )
        SELECT 'CIIP:D10HBA:' || (SELECT count(*) FROM remote) || ':' ||
            (SELECT count(*) FROM remote WHERE NOT coalesce(address ~ '^[0-9a-f.:]+\$' AND
                netmask IN ('255.255.255.255', 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), false)) || ':' ||
            (SELECT count(*) FROM rules WHERE error IS NOT NULL) || ':' ||
            (SELECT count(*) FROM (SELECT DISTINCT path FROM rules) AS files
             WHERE coalesce((pg_catalog.pg_stat_file(path, true)).modification >= pg_catalog.pg_conf_load_time(), true)) ||
            ':' || (SELECT count(*) FROM rules) || ':END'"
    PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres -XAt -w -v ON_ERROR_STOP=1 \
        "$@" -d postgres -c "$query" </dev/null 2>/dev/null
}

diagnose() {
    local state scope
    local result="MANUAL" status="수동진단" evidence="- 수신 설정: 확인 불가"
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
                evidence="- 수신 주소: 로컬 소켓 또는 루프백만 허용"
                summary="실행 중인 PostgreSQL의 수신 설정이 로컬 접속으로 제한됩니다."
                ;;
            CIIP:D10:REMOTE:END)
                evidence="- 수신 주소: 비루프백 주소 포함"
                summary="적용 중인 pg_hba 규칙과 방화벽에서 기관의 허용 IP만 접속 가능한지 확인하세요."
                if ! pg_has_submission && scope="$(hba_scope "${connection[@]}")" &&
                    [[ "$scope" =~ ^CIIP:D10HBA:([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):([0-9]{1,9}):END$ ]]; then
                    evidence+=$'\n'"- 원격 접속을 허용하는 HBA 규칙: ${BASH_REMATCH[1]}개"
                    evidence+=$'\n'"- 단일 IP로 제한하지 않은 규칙: ${BASH_REMATCH[2]}개"
                    if (( BASH_REMATCH[3] )); then
                        summary="형식 오류가 있는 HBA 규칙이 있습니다. 서버에 실제로 적용된 규칙을 확인하세요."
                    elif (( BASH_REMATCH[4] )); then
                        summary="HBA 파일이 마지막 설정 적용 이후에 바뀌었습니다. 설정을 다시 적용한 뒤 점검하세요."
                    elif (( BASH_REMATCH[5] && ! BASH_REMATCH[2] )); then
                        result="GOOD" status="양호"
                        summary="적용 중인 pg_hba 규칙이 지정한 IP 주소에서만 원격 접속을 허용합니다."
                    fi
                fi
                ;;
        esac
        case "$state" in
            CIIP:D10:LOCAL:END|CIIP:D10:REMOTE:END)
                pg_report_details "수신 설정" "SELECT 'listen_addresses: ' ||
                    coalesce(nullif(current_setting('listen_addresses'), ''), '(로컬 소켓만 사용)')
                    UNION ALL SELECT 'HBA ' || line_number || '행: ' || CASE WHEN error IS NULL THEN
                        type || ', DB ' || array_to_string(database, ',') || ', 역할 ' || array_to_string(user_name, ',') ||
                        ', 주소 ' || coalesce(address || coalesce('/' || netmask, ''), '로컬') || ', 인증 ' || auth_method
                        ELSE '형식 확인 필요' END
                    FROM pg_catalog.pg_hba_file_rules;"
                ;;
        esac
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
