#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-17
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 하
# @Title       : AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한
# @Description : UPDATE 권한을 제어하여 데이터 무단 수정 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-17"
ITEM_NAME="AuditTable은 데이터베이스 관리자 계정으로 접근하도록 제한"
SEVERITY="하"

GUIDELINE_PURPOSE="Audit Table 접근 권한을 관리자 계정으로 제한함으로써 비인가자가 감사 데이터의 수정, 삭제하는 것을 방지하고, 감사 기록의 무결성과 신뢰성을 보장하기 위함"
GUIDELINE_THREAT="Audit Table이 데이터베이스 관리자 계정에 속하지 않을 경우, 비인가자가 감사 데이터의 수정, 삭제 등을 수행할 수 있으므로 보안 사고 발생 시 원인 분석이 불가능하게 되며, 이로 인해 재발 방지를 위한 조치를 할 수 없으므로 동일 유형의 공격이 반복되거나 시스템 취약점의 악용이 반복될 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="AuditTable 접근 권한이 관리자 계정으로 설정한 경우"
GUIDELINE_CRITERIA_BAD="AuditTable 접근 권한이 일반 계정으로 설정한 경우"
GUIDELINE_REMEDIATION="AuditTable 접근 권한을 관리자 계정으로 제한"

# 6번째 열: 감사 로그 테이블(mysql.general_log, slow_log)에 일반 계정의 접근 권한이
# 있으면 1, 필수 역할을 해석하지 못하면 2, 없으면 0. SUPER 계정(역할 상속 포함)과
# 내장 계정은 관리자로 본다.
audit_access_cte() {
    cat <<'SQL'
-- MySQL 8.x. Run with complete grant catalog visibility.
WITH RECURSIVE m (s) AS (
    SELECT REPLACE(REPLACE(REPLACE(REPLACE(@@GLOBAL.mandatory_roles, '`', ''), '''', ''), '"', ''), ' ', '')
), mroles (User, Host) AS (
    SELECT u.User, u.Host FROM mysql.user u CROSS JOIN m
    WHERE FIND_IN_SET(BINARY CONCAT(u.User, '@', u.Host), BINARY m.s)
       OR (u.Host = '%' AND FIND_IN_SET(BINARY u.User, BINARY m.s))
), admins (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Super_priv = 'Y'
       OR (Host = 'localhost' AND User IN ('root','mysql.sys','mysql.session','mysql.infoschema'))
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST FROM mysql.role_edges e JOIN admins a
      ON BINARY e.FROM_USER = BINARY a.User AND e.FROM_HOST = a.Host
), acl (User, Host) AS (
    SELECT u.User, u.Host FROM mysql.user u
    -- 부분 회수는 mysql 스키마에서 회수한 권한만 제외한다.
    WHERE (u.Select_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["SELECT"]}', '$.Restrictions'), 0) = 0)
       OR (u.Insert_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["INSERT"]}', '$.Restrictions'), 0) = 0)
       OR (u.Update_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["UPDATE"]}', '$.Restrictions'), 0) = 0)
       OR (u.Delete_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["DELETE"]}', '$.Restrictions'), 0) = 0)
       OR (u.Alter_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["ALTER"]}', '$.Restrictions'), 0) = 0)
       OR (u.Drop_priv = 'Y' AND COALESCE(JSON_CONTAINS(u.User_attributes, '{"Database":"mysql","Privileges":["DROP"]}', '$.Restrictions'), 0) = 0)
    UNION DISTINCT
    SELECT User, Host FROM mysql.db
    WHERE (Db = 'mysql' OR (@@GLOBAL.partial_revokes = 0 AND 'mysql' LIKE Db))
      AND (Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
           OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y')
    UNION DISTINCT
    SELECT User, Host FROM mysql.tables_priv
    WHERE Db = 'mysql' AND Table_name IN ('general_log','slow_log')
      AND (FIND_IN_SET('Select', Table_priv) OR FIND_IN_SET('Insert', Table_priv)
           OR FIND_IN_SET('Update', Table_priv) OR FIND_IN_SET('Delete', Table_priv)
           OR FIND_IN_SET('Alter', Table_priv) OR FIND_IN_SET('Drop', Table_priv) OR Column_priv <> '')
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST FROM mysql.role_edges e JOIN acl
      ON BINARY e.FROM_USER = BINARY acl.User AND e.FROM_HOST = acl.Host
)
SQL
}

mysql_item_sql() {
    audit_access_cte
    cat <<'SQL'
, audit_access (flag) AS (
    SELECT CASE
        WHEN NOT FIND_IN_SET('TABLE', @@GLOBAL.log_output) THEN 0
        WHEN EXISTS (SELECT 1 FROM mroles r JOIN acl a ON BINARY a.User = BINARY r.User AND a.Host = r.Host)
          OR EXISTS (SELECT 1 FROM mysql.user u JOIN acl a ON BINARY a.User = BINARY u.User AND a.Host = u.Host
                     WHERE u.account_locked = 'N' AND NOT EXISTS (
                         SELECT 1 FROM admins x WHERE BINARY x.User = BINARY u.User AND x.Host = u.Host)) THEN 1
        WHEN (SELECT LENGTH(s) > 0 AND (SELECT COUNT(*) FROM mroles) < LENGTH(s) - LENGTH(REPLACE(s, ',', '')) + 1 FROM m) THEN 2
        ELSE 0 END
)
SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
               WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
       @@GLOBAL.log_output,
       IF(@@GLOBAL.sql_log_off, 1, 0),
       (SELECT flag FROM audit_access);
SQL
}

# 5.7 has no roles or partial revokes.
mysql_item_sql57() {
    cat <<'SQL'
SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
               WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
       @@GLOBAL.log_output,
       IF(@@GLOBAL.sql_log_off, 1, 0),
       IF(FIND_IN_SET('TABLE', @@GLOBAL.log_output) AND EXISTS (
           SELECT 1 FROM mysql.user u
           WHERE u.account_locked = 'N' AND u.Super_priv = 'N'
             AND NOT (u.Host = 'localhost' AND u.User IN ('root','mysql.sys','mysql.session'))
             AND (u.Select_priv = 'Y' OR u.Insert_priv = 'Y' OR u.Update_priv = 'Y'
                  OR u.Delete_priv = 'Y' OR u.Alter_priv = 'Y' OR u.Drop_priv = 'Y'
                  OR EXISTS (SELECT 1 FROM mysql.db d WHERE d.User = u.User AND d.Host = u.Host AND 'mysql' LIKE d.Db
                             AND (d.Select_priv = 'Y' OR d.Insert_priv = 'Y' OR d.Update_priv = 'Y'
                                  OR d.Delete_priv = 'Y' OR d.Alter_priv = 'Y' OR d.Drop_priv = 'Y'))
                  OR EXISTS (SELECT 1 FROM mysql.tables_priv t WHERE t.User = u.User AND t.Host = u.Host
                             AND t.Db = 'mysql' AND t.Table_name IN ('general_log','slow_log')
                             AND (FIND_IN_SET('Select', t.Table_priv) OR FIND_IN_SET('Insert', t.Table_priv)
                                  OR FIND_IN_SET('Update', t.Table_priv) OR FIND_IN_SET('Delete', t.Table_priv)
                                  OR FIND_IN_SET('Alter', t.Table_priv) OR FIND_IN_SET('Drop', t.Table_priv)
                                  OR t.Column_priv <> '')))), 1, 0);
SQL
}

# 위 조회가 실패하는 서버(8.0.16 미만, MariaDB 등)는 접근 권한을 '미확인(2)'으로 둔다.
mysql_item_sql_basic() {
    cat <<'SQL'
SELECT IF(@@GLOBAL.general_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       IF(@@GLOBAL.slow_query_log AND NOT FIND_IN_SET('NONE', @@GLOBAL.log_output), 1, 0),
       EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.PLUGINS
               WHERE PLUGIN_NAME IN ('audit_log','server_audit') AND PLUGIN_STATUS = 'ACTIVE'),
       @@GLOBAL.log_output,
       IF(@@GLOBAL.sql_log_off, 1, 0),
       2;
SQL
}

# 감사 로그 테이블에 접근할 수 있는 활성 계정과 관리자 여부. 판정에 쓰는 조회와 같은 조건이다.
audit_access_accounts() {
    local rows
    rows=$(run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" -e "$(audit_access_cte)
SELECT CONCAT(CASE
        WHEN EXISTS (SELECT 1 FROM admins x WHERE BINARY x.User = BINARY u.User AND x.Host = u.Host) THEN 'ADMIN'
        WHEN u.Create_user_priv = 'Y' OR u.Grant_priv = 'Y'
          OR EXISTS (SELECT 1 FROM mysql.global_grants g WHERE BINARY g.User = BINARY u.User AND g.Host = u.Host) THEN 'PARTIAL'
        ELSE 'USER' END, ':', u.User, '@', u.Host)
FROM mysql.user u
WHERE u.account_locked = 'N' AND (EXISTS (SELECT 1 FROM acl a WHERE BINARY a.User = BINARY u.User AND a.Host = u.Host)
   OR EXISTS (SELECT 1 FROM mroles r JOIN acl a ON BINARY a.User = BINARY r.User AND a.Host = r.Host))
ORDER BY u.User, u.Host" </dev/null 2>/dev/null) || return 1
    LC_ALL=C awk '!/^(ADMIN|PARTIAL|USER):[^@]*@.*$/ { bad=1 } { print } END { exit bad+0 }' <<< "$rows"
}

approved_admin() {
    local policy="${CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS:-}"
    dbms_used_material SYSTEM_TABLE_APPROVED_ADMINS "$policy"
    [[ -f "$policy" && -r "$policy" ]] || return 1
    LC_ALL=C CIIP_ACCOUNT="$1" awk 'NR == 1 { sub(/^\357\273\277/, "") } { sub(/\r$/, "") }
        $0 == ENVIRON["CIIP_ACCOUNT"] { found=1 } END { exit !found }' "$policy" 2>/dev/null
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# 감사 파일·테이블·외부 저장소의 실제 접근 주체를 검토한 뒤
# CIIP_MYSQL_AUDIT_ACCESS_REVIEW에 RESTRICTED 또는 EXPOSED를 지정합니다.
diagnose() {
    local stats result="MANUAL" status="수동진단" evidence=""
    local summary="감사 기록의 실제 저장 위치와 유효 접근 권한을 확인하세요."

    local mysql_display_submitted=0
    if mysql_item_rows stats &&
        [[ "$stats" =~ ^([01])$'\t'([01])$'\t'([01])$'\t'([A-Z,]+)$'\t'([01])$'\t'([012])$ ]]; then
        evidence="- 일반 로그: ${BASH_REMATCH[1]}"$'\n'"- 느린 쿼리 로그: ${BASH_REMATCH[2]}"
        evidence+=$'\n'"- 감사 플러그인 활성: ${BASH_REMATCH[3]}"$'\n'"- 일반·느린 로그 출력: ${BASH_REMATCH[4]}"
        evidence+=$'\n'"- 전역 sql_log_off: ${BASH_REMATCH[5]}"
        local access="${BASH_REMATCH[6]}" review="${CIIP_MYSQL_AUDIT_ACCESS_REVIEW:-}"
        # 접근 권한이 미확인이면 DBA 조회 결과를 추가로 받을 수 있게 둔다.
        [[ "$access" == 2 ]] || mysql_rows_ready=1
        local general="${BASH_REMATCH[1]}" plugin="${BASH_REMATCH[3]}" output="${BASH_REMATCH[4]}"
        local accounts="" row kind name note unlisted=0 ordinary=0 approved=0
        if [[ ",$output," == *,TABLE,* ]]; then
            if [[ "$mysql_display_submitted" == 1 ]]; then
                evidence+=$'\n- 감사 로그 테이블 접근 계정: 직접 조회하지 못해 이름을 표시할 수 없음 (DBA에게 제출 시점의 권한 목록 확인 요청)'
            elif accounts=$(audit_access_accounts); then
                while IFS=: read -r kind name; do
                    [[ -n "$name" ]] || continue
                    note="일반 계정"
                    if [[ "$kind" == ADMIN ]]; then note="관리자"
                    elif approved_admin "$name"; then note="승인된 관리자"; approved=$((approved + 1))
                    elif [[ "$kind" == PARTIAL ]]; then note="일부 관리 권한 보유, 승인 여부 확인 필요"; unlisted=$((unlisted + 1))
                    else ordinary=$((ordinary + 1)); fi
                    ciip_display_name name "$name"
                    evidence+=$'\n'"- 감사 로그 테이블 접근 계정: $name ($note)"
                done <<< "$accounts"
            else
                accounts=""
                evidence+=$'\n- 감사 로그 테이블 접근 계정: 직접 조회하지 못해 이름을 표시할 수 없음'
            fi
        fi
        if [[ "$access" == 1 && -n "$accounts" ]] && (( ! ordinary && unlisted )); then
            review=""
            summary="일부 관리 권한이 있는 계정이 감사 로그 테이블에 접근할 수 있습니다. 승인된 관리자인지 확인하세요."
        elif [[ "$access" == 1 && -n "$accounts" ]] && (( ! ordinary && approved )); then
            evidence+=$'\n- 일반 계정의 감사 로그 테이블 접근 권한: 없음 (승인된 관리자만 접근)'
            if [[ -z "$review" ]] && (( general && ! plugin )) && [[ "$output" == TABLE ]]; then review=RESTRICTED; fi
        elif [[ "$access" == 1 ]]; then
            review=EXPOSED
            evidence+=$'\n- 일반 계정의 감사 로그 테이블 접근 권한: 있음'
        elif [[ "$access" == 2 && "$review" != EXPOSED ]]; then
            review=""
            summary="조회로 감사 테이블 접근 권한(mandatory_roles 역할 포함)을 모두 확인하지 못해 판정할 수 없습니다."
        elif [[ "$access" == 0 && -z "$review" && "$output" == TABLE ]] && (( general && ! plugin )); then
            # 감사 기록이 이 테이블에만 있고 관리자만 접근할 수 있다.
            review=RESTRICTED
        fi
        if [[ -n "${CIIP_MYSQL_AUDIT_ACCESS_REVIEW:-}" ]]; then
            local shown
            ciip_display_name shown "$CIIP_MYSQL_AUDIT_ACCESS_REVIEW"
            evidence+=$'\n'"- 담당자 검토 (감사 저장소 접근): $shown"
            if [[ "$review" != "$CIIP_MYSQL_AUDIT_ACCESS_REVIEW" || ( "$review" != RESTRICTED && "$review" != EXPOSED ) ]]; then
                evidence+=" (판정에 미반영)"
            fi
        fi
        case "$review" in
            RESTRICTED)
                result="GOOD"
                status="양호"
                summary="감사 저장소의 유효 접근 권한이 승인된 관리자에게 제한된 것으로 확인했습니다."
                ;;
            EXPOSED)
                result="VULNERABLE"
                status="취약"
                summary="승인되지 않은 계정이 감사 저장소에 접근할 수 있는 것으로 확인했습니다."
                ;;
        esac
    fi

    if [[ "$result" == MANUAL && -z "$evidence" ]]; then
        if ! command -v mysql >/dev/null 2>&1; then
            evidence="- mysql: 명령 없음"$'\n'"- 감사 설정: 확인 불가"
        else
            evidence="- 감사 플러그인·로그 출력 설정: 확인 불가 (유효한 조회 결과 없음)"
        fi
    fi

    catalog_save_result "$ITEM_ID" "$ITEM_NAME" "$status" "$result" "$summary" "$evidence" \
        "" \
        "$GUIDELINE_PURPOSE" "$GUIDELINE_THREAT" "$GUIDELINE_CRITERIA_GOOD" \
        "$GUIDELINE_CRITERIA_BAD" "$GUIDELINE_REMEDIATION"
    verify_result_saved "$ITEM_ID"
}

diagnose
