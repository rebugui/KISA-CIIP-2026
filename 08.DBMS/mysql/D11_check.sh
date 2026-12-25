#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 상
# @Title       : DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정
# @Description : GRANT 권한을 제어하여 무단 권한 부여 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-11"
ITEM_NAME="DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정"
SEVERITY="상"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

mysql_item_sql() {
    cat <<'SQL'
-- MySQL 8.x. Run with complete grant catalog visibility.
WITH RECURSIVE acl (User, Host) AS (
    SELECT User, Host FROM mysql.user
    WHERE Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
       OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y'
    UNION DISTINCT
    SELECT User, Host FROM mysql.db
    WHERE (Db = 'mysql' OR (@@GLOBAL.partial_revokes = 0 AND 'mysql' LIKE Db))
      AND (Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
           OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y')
    UNION DISTINCT
    SELECT User, Host FROM mysql.tables_priv
    WHERE Db = 'mysql' AND (Table_priv <> '' OR Column_priv <> '')
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST FROM mysql.role_edges e JOIN acl
      ON BINARY e.FROM_USER = BINARY acl.User AND e.FROM_HOST = acl.Host
), review_acl (User, Host) AS (
    SELECT User, Host FROM mysql.db
    WHERE (LOWER(Db) IN ('performance_schema','sys')
           OR (@@GLOBAL.partial_revokes = 0 AND ('performance_schema' LIKE Db OR 'sys' LIKE Db)))
      AND (Select_priv = 'Y' OR Insert_priv = 'Y' OR Update_priv = 'Y'
           OR Delete_priv = 'Y' OR Alter_priv = 'Y' OR Drop_priv = 'Y')
    UNION DISTINCT
    SELECT User, Host FROM mysql.tables_priv
    WHERE Db IN ('performance_schema','sys') AND (Table_priv <> '' OR Column_priv <> '')
    UNION DISTINCT
    SELECT e.TO_USER, e.TO_HOST FROM mysql.role_edges e JOIN review_acl
      ON BINARY e.FROM_USER = BINARY review_acl.User AND e.FROM_HOST = review_acl.Host
), accounts AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account,
           IF(u.account_locked = 'N' AND EXISTS (
                  SELECT 1 FROM acl a WHERE BINARY a.User = BINARY u.User AND a.Host = u.Host),
              'ACCOUNT', 'REVIEW') AS kind
    FROM (SELECT User, Host FROM acl UNION DISTINCT SELECT User, Host FROM review_acl) AS holder
    JOIN mysql.user u ON BINARY holder.User = BINARY u.User AND holder.Host = u.Host
    WHERE NOT (u.User IN ('mysql.sys','mysql.session','mysql.infoschema') AND u.Host = 'localhost' AND u.account_locked = 'Y')
      -- Granted roles are stored as locked accounts; their members are judged instead.
      AND NOT (u.account_locked = 'Y' AND EXISTS (
          SELECT 1 FROM mysql.role_edges r
          WHERE BINARY r.FROM_USER = BINARY u.User AND r.FROM_HOST = u.Host))
      AND LENGTH(TRIM(@@GLOBAL.mandatory_roles)) = 0
      -- Restrictions on other schemas do not change access to mysql.
      AND NOT EXISTS (
          SELECT 1
          FROM mysql.user AS principal
          CROSS JOIN JSON_TABLE(
              COALESCE(principal.User_attributes, JSON_OBJECT()),
              '$.Restrictions[*]' COLUMNS (schema_name VARCHAR(64) PATH '$.Database')
          ) AS restriction
          WHERE LOWER(restriction.schema_name) = 'mysql'
      )
)
SELECT CONCAT('CIIP:D11:COUNT:', COUNT(*), ':END') FROM accounts WHERE kind = 'ACCOUNT'
UNION ALL
SELECT CONCAT('CIIP:D11:', kind, ':', account, ':END') FROM accounts;
SQL
}

mysql_item_sql57() {
    local accounts="SELECT u.User, u.Host, u.account_locked,
        u.account_locked = 'N' AND (u.Select_priv = 'Y' OR u.Insert_priv = 'Y' OR u.Update_priv = 'Y'
          OR u.Delete_priv = 'Y' OR u.Alter_priv = 'Y' OR u.Drop_priv = 'Y'
          OR EXISTS (SELECT 1 FROM mysql.db d WHERE d.User = u.User AND d.Host = u.Host AND 'mysql' LIKE d.Db
                     AND (d.Select_priv = 'Y' OR d.Insert_priv = 'Y' OR d.Update_priv = 'Y'
                          OR d.Delete_priv = 'Y' OR d.Alter_priv = 'Y' OR d.Drop_priv = 'Y'))
          OR EXISTS (SELECT 1 FROM mysql.tables_priv t WHERE t.User = u.User AND t.Host = u.Host
                     AND t.Db = 'mysql' AND (t.Table_priv <> '' OR t.Column_priv <> ''))) AS direct,
        (EXISTS (SELECT 1 FROM mysql.db d WHERE d.User = u.User AND d.Host = u.Host
                 AND ('mysql' LIKE d.Db OR 'performance_schema' LIKE d.Db OR 'sys' LIKE d.Db)
                 AND (d.Select_priv = 'Y' OR d.Insert_priv = 'Y' OR d.Update_priv = 'Y'
                      OR d.Delete_priv = 'Y' OR d.Alter_priv = 'Y' OR d.Drop_priv = 'Y'))
         OR EXISTS (SELECT 1 FROM mysql.tables_priv t WHERE t.User = u.User AND t.Host = u.Host
                    AND t.Db IN ('mysql','performance_schema','sys') AND (t.Table_priv <> '' OR t.Column_priv <> ''))
         OR u.Select_priv = 'Y' OR u.Insert_priv = 'Y' OR u.Update_priv = 'Y'
         OR u.Delete_priv = 'Y' OR u.Alter_priv = 'Y' OR u.Drop_priv = 'Y') AS any_access
        FROM mysql.user u
        WHERE NOT (u.User IN ('mysql.sys','mysql.session','mysql.infoschema') AND u.Host = 'localhost' AND u.account_locked = 'Y')"
    printf "SELECT CONCAT('CIIP:D11:COUNT:', COUNT(*), ':END') FROM (%s) a WHERE a.direct\n" "$accounts"
    printf "UNION ALL SELECT CONCAT('CIIP:D11:', IF(a.direct, 'ACCOUNT', 'REVIEW'), ':', a.User, '@', a.Host, ':END') FROM (%s) a WHERE a.any_access;\n" "$accounts"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# mysql 시스템 스키마 접근을 승인한 계정을 사용자@호스트 형식으로 기록합니다.
# 필수 역할 또는 mysql 스키마에 대한 부분 권한 취소가 있으면 유효 권한을 수동으로 확인합니다.
with_mysql_item_inventory \
    "${CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS:-}" ""
