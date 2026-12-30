#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 중
# @Title       : 인가되지 않은 GRANTOPTION 사용 제한
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-21"
ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

pg_item_query() {
    printf '%s\n' "WITH current_db AS (
        SELECT datdba, datacl FROM pg_catalog.pg_database WHERE datname=current_database()
    ), object_acl AS (
        SELECT c.relowner AS owner, c.relacl AS acl FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT c.relowner, a.attacl FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
        WHERE a.attnum > 0 AND NOT a.attisdropped
          AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT p.proowner, p.proacl FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT CASE WHEN n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='pg_database_owner')
                    THEN d.datdba ELSE n.nspowner END, n.nspacl
        FROM pg_catalog.pg_namespace n CROSS JOIN current_db d
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT ty.typowner, ty.typacl FROM pg_catalog.pg_type ty
        JOIN pg_catalog.pg_namespace n ON n.oid=ty.typnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT d.datdba, d.datacl FROM current_db d
    )
    SELECT 'CIIP:D21:' || COUNT(*) || ':END'
    FROM object_acl x CROSS JOIN LATERAL pg_catalog.aclexplode(x.acl) a
    JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
    WHERE a.is_grantable AND a.grantee <> x.owner AND r.rolcanlogin AND NOT r.rolsuper;"
}

# 판정용 건수와 같은 조건으로 권한을 받은 역할과 객체 이름을 조회한다.
pg_item_names_query() {
    printf '%s\n' "WITH items AS (
        SELECT CASE c.relkind WHEN 'S' THEN 'SEQUENCE ' WHEN 'v' THEN 'VIEW ' WHEN 'm' THEN 'VIEW ' ELSE 'TABLE ' END
            || n.nspname || '.' || c.relname AS name, c.relowner AS owner, c.relacl AS acl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT 'COLUMN ' || n.nspname || '.' || c.relname || '.' || a.attname, c.relowner, a.attacl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
        JOIN pg_catalog.pg_attribute a ON a.attrelid=c.oid
        WHERE a.attnum > 0 AND NOT a.attisdropped
          AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT 'ROUTINE ' || n.nspname || '.' || p.proname || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')',
            p.proowner, p.proacl
        FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT 'SCHEMA ' || n.nspname,
            CASE WHEN n.nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname='pg_database_owner')
                 THEN d.datdba ELSE n.nspowner END, n.nspacl
        FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_database d ON d.datname=current_database()
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT 'TYPE ' || n.nspname || '.' || ty.typname, ty.typowner, ty.typacl
        FROM pg_catalog.pg_type ty JOIN pg_catalog.pg_namespace n ON n.oid=ty.typnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname !~ '^pg_(toast|temp_)'
        UNION ALL
        SELECT 'DATABASE ' || d.datname, d.datdba, d.datacl
        FROM pg_catalog.pg_database d WHERE d.datname=current_database()
    )
    SELECT regexp_replace(r.rolname || ': ' || x.name, '[[:cntrl:]]', '?', 'g')
        || ' (' || string_agg(DISTINCT a.privilege_type, ', ') || ')'
    FROM items x CROSS JOIN LATERAL pg_catalog.aclexplode(x.acl) a
    JOIN pg_catalog.pg_roles r ON r.oid=a.grantee
    WHERE a.is_grantable AND a.grantee <> x.owner AND r.rolcanlogin AND NOT r.rolsuper
    GROUP BY r.rolname, x.name ORDER BY r.rolname, x.name;"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local result="MANUAL" status="수동진단" summary
    local checked findings incomplete scan
    local query="$(pg_item_query)"

    scan=$(scan_postgresql_catalogs "$query" \
        '^CIIP:D21:(0|[1-9][0-9]{0,9}):END$' 'CIIP:D21:0:END' '직접 재부여 %s건' "$(pg_item_names_query)")
    read -r checked findings incomplete <<< "$scan"
    if (( findings )); then
        result="VULNERABLE" status="취약"
        summary="일반 로그인 역할에 직접 부여된 객체 권한 재부여 옵션이 있습니다."
    elif (( checked && ! incomplete )); then
        result="GOOD" status="양호"
        summary="점검한 테이블·열·루틴·스키마·타입·데이터베이스에 일반 로그인 역할로 직접 부여된 재부여 옵션이 없습니다."
    else
        summary="일부 데이터베이스의 객체 권한을 확인할 수 없습니다."
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "- 확인한 데이터베이스: ${checked}개"$'\n'"- 직접 재부여 확인: ${findings}개"$'\n'"- 추가 확인: ${incomplete}개"$'\n'"${scan#*$'\n'}" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
