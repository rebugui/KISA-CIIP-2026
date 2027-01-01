#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 하
# @Title       : AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : 과도한 권한 부여 방지 및 최소 권한 원칙 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-17"
ITEM_NAME="AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

pg_item_query() {
    local object="$1"
    printf '%s\n' "WITH RECURSIVE target AS (
                SELECT c.oid, c.relowner FROM pg_catalog.pg_class c
                WHERE c.oid = pg_catalog.to_regclass('$object') AND c.relkind IN ('r','p')
                UNION
                SELECT c.oid, c.relowner FROM target t
                JOIN pg_catalog.pg_inherits i ON i.inhparent = t.oid
                JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
            ), privileged AS (
                SELECT r.oid FROM pg_catalog.pg_roles r CROSS JOIN target t
                WHERE has_table_privilege(r.oid, t.oid,
                    'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' ||
                    CASE WHEN current_setting('server_version_num')::integer >= 170000
                         THEN ', MAINTAIN' ELSE '' END)
                   OR has_any_column_privilege(r.oid, t.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
            )
            SELECT 'CIIP:D17:' || CASE
                WHEN NOT EXISTS (SELECT 1 FROM target) THEN 'UNKNOWN'
                WHEN EXISTS (SELECT 1 FROM target t JOIN pg_catalog.pg_roles r ON r.oid=t.relowner
                             WHERE NOT r.rolsuper) THEN 'EXCESS'
                WHEN EXISTS (
                    SELECT 1 FROM pg_catalog.pg_roles r CROSS JOIN privileged p
                    WHERE r.rolcanlogin AND NOT r.rolsuper AND (r.oid=p.oid OR pg_has_role(r.oid, p.oid,
                        CASE WHEN current_setting('server_version_num')::integer >= 160000
                             THEN 'SET' ELSE 'MEMBER' END))
                ) THEN 'EXCESS' ELSE 'RESTRICTED' END || ':END';"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local database="${CIIP_POSTGRESQL_AUDIT_DB:-postgres}" object query state
    local result="MANUAL" status="수동진단"
    local summary="기관의 감사 테이블을 스키마.테이블 형식으로 지정하세요."
    local checked=0 violations=0 incomplete=0 reviewed="" details="" display
    local -a connection=(-U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi

    if [[ "$database" =~ ^[[:alnum:]_.\ -]+$ ]]; then
        for object in "$@"; do
            ciip_display_name display "$object"
            if [[ ! "$object" =~ ^[a-zA-Z_][a-zA-Z0-9_]{0,62}\.[a-zA-Z_][a-zA-Z0-9_]{0,62}$ ]]; then
                details+=$'\n'"- 감사 테이블 $display: 확인 불가 (이름 형식 오류)"
                incomplete=$((incomplete + 1))
                continue
            fi
            query="$(pg_item_query "$object")"
            if state="$(PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" -XAt -w -v ON_ERROR_STOP=1 \
                "${connection[@]}" --dbname="$database" -c "$query" </dev/null 2>/dev/null)"; then
                case "$state" in
                    CIIP:D17:RESTRICTED:END)
                        details+=$'\n'"- 감사 테이블 $display: 관리자 권한으로 제한"
                        checked=$((checked + 1)); reviewed="${reviewed:+$reviewed, }$object"; continue ;;
                    CIIP:D17:EXCESS:END)
                        details+=$'\n'"- 감사 테이블 $display: 비관리자 소유 또는 접근 권한 확인"
                        reviewed="${reviewed:+$reviewed, }$object"
                        checked=$((checked + 1)); violations=$((violations + 1)); continue ;;
                esac
            fi
            details+=$'\n'"- 감사 테이블 $display: 확인 불가 (대상 또는 권한 조회 미확인)"
            incomplete=$((incomplete + 1))
        done
    else
        incomplete=$#
    fi
    if (( violations )); then
        result="VULNERABLE" status="취약"
        summary="지정한 감사 테이블에서 비관리자 소유권 또는 접근 권한이 확인되었습니다."
    elif (( checked && ! incomplete )); then
        result="GOOD" status="양호"
        summary="지정한 감사 테이블의 소유권 및 조회된 접근 권한이 관리자에게 제한됩니다."
    elif (( incomplete )); then
        summary="감사 데이터베이스와 테이블 이름, 카탈로그 조회 가능 여부를 확인하세요."
    fi
    local evidence="- 확인한 감사 테이블: ${checked}개"$'\n'"- 권한 기준 위반: ${violations}개"$'\n'"- 추가 확인: ${incomplete}개"
    ciip_display_name display "$database"
    evidence+=$'\n'"- 대상 DB: $display$details"
    if (( checked )); then
        evidence+=$'\n'"- 확인 범위: 지정한 감사 테이블(${reviewed})만 확인"
        # reviewed contains only the validated schema.table names above.
        pg_report_details "감사 테이블 권한" "WITH RECURSIVE targets(oid) AS (
                SELECT pg_catalog.to_regclass(t.name)::oid
                FROM unnest(string_to_array('$reviewed', ', ')) AS t(name)
                UNION
                SELECT i.inhrelid FROM targets t JOIN pg_catalog.pg_inherits i ON i.inhparent=t.oid
            ), permissions AS (
                SELECT c.oid, NULL::name AS column_name, c.relacl AS acl
                FROM targets t JOIN pg_catalog.pg_class c ON c.oid=t.oid
                UNION ALL
                SELECT a.attrelid, a.attname, a.attacl
                FROM targets t JOIN pg_catalog.pg_attribute a ON a.attrelid=t.oid
                WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
            )
            SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) ||
                coalesce(', 열 ' || quote_ident(p.column_name), '') ||
                ', 소유자 ' || pg_catalog.pg_get_userbyid(c.relowner) ||
                coalesce(', 역할 ' || CASE WHEN a.grantee = 0 THEN 'PUBLIC' WHEN a.grantee IS NOT NULL THEN pg_catalog.pg_get_userbyid(a.grantee) END ||
                ' (' || string_agg(DISTINCT a.privilege_type, ', ' ORDER BY a.privilege_type) || ')', '')
            FROM permissions p JOIN pg_catalog.pg_class c ON c.oid=p.oid
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            LEFT JOIN LATERAL pg_catalog.aclexplode(p.acl) a ON true
            GROUP BY n.nspname, c.relname, c.relowner, p.column_name, a.grantee ORDER BY 1;" "$database"
        # The same access test as pg_item_query, so the roles behind the verdict are named. Shown only.
        pg_report_details "접근 가능한 비관리자 로그인 역할" "/* CIIP:D17LOGIN */ WITH RECURSIVE targets(oid) AS (
                SELECT pg_catalog.to_regclass(t.name)::oid
                FROM unnest(string_to_array('$reviewed', ', ')) AS t(name)
                UNION
                SELECT i.inhrelid FROM targets t JOIN pg_catalog.pg_inherits i ON i.inhparent=t.oid
            ), privileged AS (
                SELECT t.oid AS target, r.oid, r.rolname FROM pg_catalog.pg_roles r CROSS JOIN targets t
                WHERE has_table_privilege(r.oid, t.oid,
                    'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER' ||
                    CASE WHEN current_setting('server_version_num')::integer >= 170000
                         THEN ', MAINTAIN' ELSE '' END)
                   OR has_any_column_privilege(r.oid, t.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
            )
            SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) || ', 역할 ' || r.rolname ||
                CASE WHEN bool_or(p.oid = r.oid) THEN ''
                     ELSE ', SET ROLE 대상 ' || string_agg(p.rolname::text, ', ' ORDER BY p.rolname) END
            FROM privileged p JOIN pg_catalog.pg_roles r ON r.rolcanlogin AND NOT r.rolsuper
                AND (r.oid=p.oid OR pg_has_role(r.oid, p.oid,
                    CASE WHEN current_setting('server_version_num')::integer >= 160000 THEN 'SET' ELSE 'MEMBER' END))
            JOIN pg_catalog.pg_class c ON c.oid=p.target
            JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
            GROUP BY n.nspname, c.relname, r.rolname ORDER BY 1;" "$database"
    elif [[ ! -s "${CIIP_COMMAND_LOG:-}" && ! -s "${CIIP_COMMAND_LOG:-}.reason" ]]; then
        command_none "유효한 감사 데이터베이스와 테이블 지정 필요"
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

# The platform runner invokes checks without positional arguments.
if (( $# == 0 )) && [[ -n "${CIIP_POSTGRESQL_AUDIT_TABLES:-}" ]]; then
    case "$CIIP_POSTGRESQL_AUDIT_TABLES" in
        *$'\n'*|,*|*,|*,,*) set -- "$CIIP_POSTGRESQL_AUDIT_TABLES" ;;
        *)
            IFS=, read -r -a audit_tables <<< "$CIIP_POSTGRESQL_AUDIT_TABLES"
            set -- "${audit_tables[@]}"
            ;;
    esac
fi
diagnose "$@"
