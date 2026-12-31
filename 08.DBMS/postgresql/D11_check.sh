#!/bin/bash

# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : PostgreSQL
# @Severity    : 상
# @Title       : DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
# @Description : 불필요한 접속 경로 제한 및 접근 통제
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/postgresql.sh" || exit 1

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

pg_login_reach() {
    cat <<'SQL'
logins AS (
        SELECT l.oid, l.rolname FROM pg_catalog.pg_roles l
        WHERE l.rolcanlogin AND NOT l.rolsuper AND NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles s WHERE s.rolsuper AND pg_has_role(l.oid, s.oid, 'MEMBER')
        )
    ), reach AS (
        SELECT DISTINCT l.oid AS login, l.rolname, g.oid AS role, g.rolname AS via
        FROM logins l
        JOIN pg_catalog.pg_roles m ON m.oid = l.oid OR pg_has_role(l.oid, m.oid,
            CASE WHEN current_setting('server_version_num')::integer >= 160000
                 THEN 'SET' ELSE 'MEMBER' END)
        JOIN pg_catalog.pg_roles g ON g.oid = m.oid OR pg_has_role(m.oid, g.oid, 'USAGE')
    )
SQL
}

pg_information_writes() {
    cat <<'SQL'
info_tables AS (
    SELECT c.oid, c.relname, c.relacl
    FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'information_schema' AND c.relkind IN ('r','p')
), info_acl AS (
    SELECT oid, relname, 0 AS subid, NULL::name AS attname, relacl AS acl FROM info_tables
    UNION ALL
    SELECT t.oid, t.relname, a.attnum, a.attname, a.attacl
    FROM info_tables t JOIN pg_catalog.pg_attribute a ON a.attrelid = t.oid
    WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
), info_writes AS (
    SELECT c.relname, c.attname, x.grantee, x.privilege_type
    FROM info_acl c CROSS JOIN LATERAL pg_catalog.aclexplode(c.acl) x
    LEFT JOIN pg_catalog.pg_init_privs init ON init.classoid = 'pg_catalog.pg_class'::regclass
        AND init.objoid = c.oid AND init.objsubid = c.subid
    WHERE x.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE','TRIGGER','REFERENCES')
      AND CASE WHEN x.grantee = 0 THEN TRUE ELSE NOT EXISTS (
          SELECT 1 FROM pg_catalog.pg_roles s WHERE s.rolsuper
          AND (s.oid = x.grantee OR pg_has_role(x.grantee, s.oid, 'MEMBER'))
      ) END
      AND NOT EXISTS (
          SELECT 1 FROM pg_catalog.aclexplode(init.initprivs) original
          WHERE original.grantee IN (0, x.grantee) AND original.privilege_type = x.privilege_type
            AND (original.is_grantable OR NOT x.is_grantable)
      )
)
SQL
}

pg_item_query() {
    # 제출 자료의 조회 키는 공백까지 포함한 SQL 본문으로 계산한다.
    local tables="" grants="" extra="" usable
    if [[ "${1:-}" == legacy ]]; then
        usable="CASE WHEN a.grantee = 0 THEN TRUE ELSE
                pg_has_role(r.oid, a.grantee, 'USAGE') OR pg_has_role(r.oid, a.grantee,
                    CASE WHEN current_setting('server_version_num')::integer >= 160000
                         THEN 'SET' ELSE 'MEMBER' END)
            END"
    else
        tables="$(pg_information_writes), $(pg_login_reach), "
        usable="a.grantee = 0 OR EXISTS (
                SELECT 1 FROM reach u WHERE u.login = r.oid AND u.role = a.grantee
            )"
        # 같은 로그인 역할이 여러 경로로 권한을 받아도 아래 EXISTS에서 한 번만 센다.
        grants=" UNION SELECT grantee FROM info_writes"
        # 일반 로그인 역할이 없어도 PUBLIC 쓰기는 별도 위반이다.
        extra=" + CASE WHEN COUNT(*) FILTER (WHERE NOT r.dba_member) = 0
            AND EXISTS (SELECT 1 FROM info_writes WHERE grantee = 0) THEN 1 ELSE 0 END"
    fi
    printf '%s\n' "WITH ${tables}catalog_relations AS (
        SELECT c.oid, c.relname, c.relowner, c.relacl FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'pg_catalog' AND c.relkind IN ('r','p','v','m','f')
    ), protected AS (
        SELECT oid FROM catalog_relations WHERE relname IN ('pg_authid', 'pg_shadow')
    ), catalog_acl AS (
        SELECT oid, relowner, 0 AS subid, relacl AS acl FROM catalog_relations WHERE relacl IS NOT NULL
        UNION ALL
        SELECT c.oid, c.relowner, a.attnum, a.attacl FROM catalog_relations c
        JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE a.attnum > 0 AND NOT a.attisdropped AND a.attacl IS NOT NULL
    ), added_grants AS (
        SELECT DISTINCT current_acl.grantee
        FROM catalog_acl c
        CROSS JOIN LATERAL pg_catalog.aclexplode(c.acl) current_acl
        LEFT JOIN pg_catalog.pg_init_privs init ON init.classoid = 'pg_catalog.pg_class'::regclass
            AND init.objoid = c.oid AND init.objsubid = c.subid
        WHERE current_acl.grantee <> c.relowner
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.aclexplode(init.initprivs) original
              WHERE original.grantee IN (0, current_acl.grantee)
                AND original.privilege_type = current_acl.privilege_type
                AND (original.is_grantable OR NOT current_acl.is_grantable)
          )${grants}
    ), privileged AS (
        SELECT candidate.oid FROM pg_catalog.pg_roles candidate
        WHERE EXISTS (
            SELECT 1 FROM protected p
            WHERE has_table_privilege(candidate.oid, p.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
               OR has_any_column_privilege(candidate.oid, p.oid, 'SELECT, INSERT, UPDATE, REFERENCES')
        )
    )
    , counts AS (
    SELECT (SELECT COUNT(*) FROM protected) AS protected_count,
        COUNT(*) FILTER (WHERE NOT r.dba_member AND EXISTS (
            SELECT 1 FROM privileged p WHERE p.oid = r.oid OR pg_has_role(r.oid, p.oid,
                CASE WHEN current_setting('server_version_num')::integer >= 160000
                     THEN 'SET' ELSE 'MEMBER' END)
        )) AS direct_count,
        COUNT(*) FILTER (WHERE NOT r.dba_member AND EXISTS (
            SELECT 1 FROM added_grants a
            WHERE ${usable}
        ))${extra} AS added_count,
        COUNT(*) FILTER (WHERE r.dba_member) AS dba_members
    FROM (
        SELECT l.oid, EXISTS (
            SELECT 1 FROM pg_catalog.pg_roles s WHERE s.rolsuper AND pg_has_role(l.oid, s.oid, 'MEMBER')
        ) AS dba_member
        FROM pg_catalog.pg_roles l WHERE l.rolcanlogin AND NOT l.rolsuper
    ) AS r
    )
    SELECT CASE
        WHEN direct_count = 0 AND added_count = 0 AND dba_members > 0
            THEN 'CIIP:D11:REVIEW_SUPERUSER_MEMBERS:END'
        ELSE 'CIIP:D11:' || protected_count || ':' || direct_count || ':' || added_count || ':END'
    END FROM counts;"
}

# 접근할 수 있는 로그인 역할과, 설치 뒤 추가로 부여된 권한을 이름으로 조회한다.
pg_item_names_query() {
    printf '%s\n' "WITH $(pg_information_writes), $(pg_login_reach), relations AS (
        SELECT c.oid, c.relname, c.relowner, c.relacl, c.relname IN ('pg_authid', 'pg_shadow') AS protected
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'pg_catalog' AND c.relkind IN ('r','p','v','m','f')
    ), access AS (
        SELECT r.rolname, r.login, r.role, r.via, c.relname, v.priv
        FROM reach r CROSS JOIN relations c
        CROSS JOIN unnest(ARRAY['SELECT','INSERT','UPDATE','REFERENCES','DELETE','TRUNCATE','TRIGGER']) AS v(priv)
        WHERE c.protected AND CASE WHEN v.priv IN ('SELECT','INSERT','UPDATE','REFERENCES')
            THEN has_any_column_privilege(r.role, c.oid, v.priv) AND NOT has_any_column_privilege('public', c.oid, v.priv)
            ELSE has_table_privilege(r.role, c.oid, v.priv) AND NOT has_table_privilege('public', c.oid, v.priv) END
    ), acls AS (
        SELECT oid, relname, relowner, protected, 0 AS subid, NULL::name AS attname, relacl AS acl FROM relations
        UNION ALL
        SELECT c.oid, c.relname, c.relowner, c.protected, a.attnum, a.attname, a.attacl
        FROM relations c JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid
        WHERE a.attnum > 0 AND NOT a.attisdropped
    ), added AS (
        SELECT c.relname, c.attname, x.grantee, x.privilege_type
        FROM acls c CROSS JOIN LATERAL pg_catalog.aclexplode(c.acl) x
        LEFT JOIN pg_catalog.pg_init_privs init ON init.classoid = 'pg_catalog.pg_class'::regclass
            AND init.objoid = c.oid AND init.objsubid = c.subid
        WHERE x.grantee <> c.relowner
          AND NOT EXISTS (
              SELECT 1 FROM pg_catalog.aclexplode(init.initprivs) original
              WHERE original.grantee IN (0, x.grantee) AND original.privilege_type = x.privilege_type
                AND (original.is_grantable OR NOT x.is_grantable)
          )
          AND (x.grantee = 0 OR EXISTS (SELECT 1 FROM reach r WHERE r.role = x.grantee))
          AND NOT (c.protected AND x.grantee IN (SELECT oid FROM logins))
    ), lines AS (
        SELECT rolname || ': pg_catalog.' || relname || ' (' || string_agg(DISTINCT priv, ', ') || ')'
            || COALESCE(', via ' || string_agg(DISTINCT via::text, ', ') FILTER (WHERE role <> login), '') AS line
        FROM access GROUP BY rolname, relname
        UNION ALL
        SELECT 'GRANT TO ' || COALESCE((SELECT g.rolname FROM pg_catalog.pg_roles g WHERE g.oid = a.grantee), 'PUBLIC')
            || ': pg_catalog.' || a.relname || COALESCE('.' || a.attname, '')
            || ' (' || string_agg(DISTINCT a.privilege_type, ', ') || ')'
            || COALESCE(', used by ' || (SELECT string_agg(r.rolname::text, ', ' ORDER BY r.rolname)
                FROM reach r WHERE r.role = a.grantee AND r.login <> a.grantee), '')
        FROM added a GROUP BY a.grantee, a.relname, a.attname
        UNION ALL
        SELECT 'GRANT TO ' || COALESCE(g.rolname::text, 'PUBLIC')
            || ': information_schema.' || w.relname || COALESCE('.' || w.attname, '')
            || ' (' || string_agg(DISTINCT w.privilege_type, ', ') || ')'
            || COALESCE(', used by ' || (SELECT string_agg(r.rolname::text, ', ' ORDER BY r.rolname)
                FROM reach r WHERE r.role = w.grantee AND r.login <> w.grantee), '')
        FROM info_writes w LEFT JOIN pg_catalog.pg_roles g ON g.oid = w.grantee
        WHERE w.grantee = 0 OR EXISTS (SELECT 1 FROM reach r WHERE r.role = w.grantee)
        GROUP BY w.grantee, g.rolname, w.relname, w.attname
    )
    SELECT regexp_replace(line, '[[:cntrl:]]', '?', 'g') FROM lines ORDER BY 1;"
}

# 공용 스캔은 위반 DB만 상세 조회하므로, 미사용 부여는 판정과 별도로 표시한다.
pg_unused_info_grants() {
    local databases database rows line display query
    local -a connection=(-XAt -w -v ON_ERROR_STOP=1 -U "${DB_ADMIN_USER:-postgres}" -p "${DB_PORT:-5432}")
    if [[ -n "${DB_HOST:-}" ]]; then connection+=(-h "$DB_HOST"); fi
    databases=$(PGDATABASE=postgres PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read postgres \
        "${connection[@]}" -c "$(pg_database_inventory)" </dev/null 2>/dev/null) || return 0
    query="WITH $(pg_information_writes), $(pg_login_reach)
        SELECT DISTINCT 'CIIP:UNUSED:' || regexp_replace(g.rolname::text, '[[:cntrl:]]', '?', 'g')
        FROM info_writes w JOIN pg_catalog.pg_roles g ON g.oid = w.grantee
        WHERE NOT EXISTS (SELECT 1 FROM reach r WHERE r.role = w.grantee) ORDER BY 1;"
    while IFS= read -r database; do
        [[ "$database" =~ ^CIIP:DB:([^[:cntrl:]]+)$ ]] || continue
        database=${BASH_REMATCH[1]}
        rows=$(PGDATABASE="$database" PGPASSWORD="${DB_ADMIN_PASS:-${PGPASSWORD:-}}" pg_catalog_read "$database" \
            "${connection[@]}" -c "$query" </dev/null 2>/dev/null) || continue
        [[ -n "$rows" ]] || continue
        ciip_display_name display "$database"
        while IFS= read -r line; do
            [[ "$line" == CIIP:UNUSED:?* ]] || continue
            ciip_display_name line "${line#CIIP:UNUSED:}"
            printf '\n- DB %s: 참고 (비관리자 로그인 역할이 사용할 수 없는 information_schema 쓰기 권한): %s' "$display" "$line"
        done <<< "$rows"
    done <<< "$databases"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then
    shift
    pg_export_item "$@"
    exit $?
fi


diagnose() {
    local checked=0 findings=0 incomplete=0 scan
    local result="MANUAL" status="수동진단" evidence=""
    local summary="대상 PostgreSQL 시스템 카탈로그의 유효 권한을 확인하세요."
    local query="$(pg_item_query)" legacy=0 previous file="${CIIP_POSTGRESQL_CATALOG_D11:-}"
    if [[ -f "$file" && ! -L "$file" && -r "$file" ]]; then
        previous="$(pg_item_query legacy)"
        if grep -qF "BEGIN|D-11|$(pg_query_key "$previous")|" -- "$file"; then
            query="$previous"
            legacy=1
        fi
    fi
    scan=$(scan_postgresql_catalogs "$query" \
        '^CIIP:D11:2:(0|[1-9][0-9]{0,9}):(0|[1-9][0-9]{0,9}):END$' 'CIIP:D11:2:0:0:END' \
        '인증 카탈로그 접근 역할 %s개, 추가 권한 사용 역할(PUBLIC 포함) %s개' "$(pg_item_names_query)")
    read -r checked findings incomplete <<< "$scan"
    evidence="- 확인한 데이터베이스: ${checked}개"$'\n'"- 비관리자 접근 확인: ${findings}개"$'\n'"${scan#*$'\n'}"
    if (( checked )) && ! pg_has_submission; then evidence+="$(pg_unused_info_grants)"; fi
    evidence+=$'\n'"- 추가 확인: ${incomplete}개"
    if (( legacy )); then
        evidence+=$'\n- 이전 제출 자료: information_schema 쓰기 권한 추가 확인 필요'
    fi
    if (( findings )); then
        result="VULNERABLE" status="취약"
        summary="보호된 인증 카탈로그 또는 추가된 카탈로그 권한에 비관리자 접근이 확인되었습니다."
    elif (( legacy )); then
        summary="이전 자료로는 information_schema 쓰기 권한을 확인할 수 없습니다. 새 SQL로 다시 수집하세요."
    elif (( checked && ! incomplete )); then
        result="GOOD" status="양호"
        summary="접속 가능한 모든 데이터베이스에서 대상 카탈로그에 대한 비관리자 접근이 확인되지 않았습니다. 설치 때 PUBLIC에 부여되는 기본 조회 권한은 판정에서 제외했습니다."
    else
        summary="일부 데이터베이스의 카탈로그 권한을 확인할 수 없거나 슈퍼유저 역할의 구성원이 있습니다. 해당 계정이 DBA인지 확인하세요."
    fi
    pg_save_catalog_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" \
        "$GUIDELINE_CRITERIA_GOOD" "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
