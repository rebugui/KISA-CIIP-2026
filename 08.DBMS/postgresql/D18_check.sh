#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-18
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : 응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정
# @Description : 과도한 권한 부여 방지 및 최소 권한 원칙 적용
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-18"
ITEM_NAME="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정"
SEVERITY="상"

GUIDELINE_PURPOSE="응용 프로그램 또는 DBA 계정의 Role을 점검하여 일반 계정으로 응용 프로그램 테이블이나 DBA 테이블의 접근을 차단하기 위함"
GUIDELINE_THREAT="응용 프로그램 또는 DBA 계정의 Role이 Public으로 설정된 경우 일반 계정에서도 응용 프로그램 테이블 및 DBA 테이블로 접근할 수 있으므로 중요 정보 유출의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="DBA 계정의 Role이 Public으로 설정되지 않은 경우"
GUIDELINE_CRITERIA_BAD="DBA 계정의 Role이 Public으로 설정된 경우"
GUIDELINE_REMEDIATION="DBA 계정의 Role 설정에서 Public 그룹 권한 취소"

pg_item_query() {
    printf '%s\n' "WITH relations AS (
        SELECT c.oid, c.relacl FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname !~ '^pg_(toast|temp_)'
          AND c.relkind IN ('r','p','v','m','f')
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.pg_depend d
              WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
          )
    ), object_acl AS (
        SELECT relacl AS acl FROM relations
        UNION ALL
        SELECT a.attacl FROM pg_catalog.pg_attribute a
        JOIN relations r ON r.oid = a.attrelid
        WHERE a.attnum > 0 AND NOT a.attisdropped
    )
    SELECT 'CIIP:D18:' || COUNT(*) || ':END'
    FROM object_acl x CROSS JOIN LATERAL pg_catalog.aclexplode(x.acl) a
    WHERE a.grantee = 0;"
}

# 판정용 건수와 같은 조건으로 대상 이름을 조회한다.
pg_item_names_query() {
    printf '%s\n' "SELECT regexp_replace(n.nspname || '.' || c.relname || COALESCE('.' || x.attname, ''), '[[:cntrl:]]', '?', 'g')
        || ' (' || string_agg(DISTINCT a.privilege_type, ', ') || ')'
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    CROSS JOIN LATERAL (
        SELECT NULL::name AS attname, c.relacl AS acl
        UNION ALL
        SELECT t.attname, t.attacl FROM pg_catalog.pg_attribute t
        WHERE t.attrelid = c.oid AND t.attnum > 0 AND NOT t.attisdropped
    ) x
    CROSS JOIN LATERAL pg_catalog.aclexplode(x.acl) a
    WHERE a.grantee = 0 AND n.nspname NOT IN ('pg_catalog', 'information_schema')
      AND n.nspname !~ '^pg_(toast|temp_)' AND c.relkind IN ('r','p','v','m','f')
      AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_depend d
          WHERE d.classid = 'pg_catalog.pg_class'::regclass AND d.objid = c.oid AND d.deptype = 'e'
      )
    GROUP BY n.nspname, c.relname, x.attname ORDER BY n.nspname, c.relname, x.attname NULLS FIRST;"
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
        '^CIIP:D18:(0|[1-9][0-9]{0,9}):END$' 'CIIP:D18:0:END' 'PUBLIC 권한 %s건' "$(pg_item_names_query)")
    read -r checked findings incomplete <<< "$scan"
    if (( findings )); then
        summary="애플리케이션 테이블·뷰 또는 열에 PUBLIC 권한이 있습니다. 응용 프로그램·DBA 역할의 권한인지 확인하세요."
    elif (( checked && ! incomplete )); then
        result="GOOD" status="양호"
        summary="점검한 애플리케이션 테이블·뷰 및 열에 PUBLIC 권한이 없습니다."
    else
        summary="일부 데이터베이스의 객체 권한을 확인할 수 없습니다."
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" \
        "- 확인한 데이터베이스: ${checked}개"$'\n'"- PUBLIC 권한 확인: ${findings}개"$'\n'"${scan#*$'\n'}"$'\n'"- 추가 확인: ${incomplete}개" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
