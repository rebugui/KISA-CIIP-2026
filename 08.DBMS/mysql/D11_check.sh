#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Version: 1.0.1
# @Last Updated: 2026-01-16
# ============================================================================
# [점검 항목 상세]
# @ID          : D-11
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : DBMS GRANT 권한 점검
# @Description : GRANT 권한을 제어하여 무단 권한 부여 방지
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

with_mysql_account_inventory() (
    local evidence="$1" diagnosis="$2" snapshot
    shift 2
    if [[ -f "$evidence" && -r "$evidence" ]] && snapshot="$(mktemp)"; then
        trap 'rm -f -- "$snapshot"' EXIT
        if run_mysql_catalog "${DB_USER:-root}" "${DB_PASSWORD:-}" > "$snapshot" 2>/dev/null <<'SQL'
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
), accounts AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account
    FROM acl JOIN mysql.user u ON BINARY acl.User = BINARY u.User AND acl.Host = u.Host
    WHERE u.account_locked = 'N'
      AND u.User NOT IN ('mysql.sys','mysql.session','mysql.infoschema')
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
SELECT CONCAT('CIIP:D11:COUNT:', COUNT(*), ':END') FROM accounts
UNION ALL
SELECT CONCAT('CIIP:D11:ACCOUNT:', account, ':END') FROM accounts;
SQL
        then
            "$diagnosis" "$snapshot" "$evidence" "$@"
            return
        fi
    fi
    "$diagnosis" "" "$evidence" "$@"
)


ITEM_ID="D-11"
ITEM_NAME="일반 계정의 시스템 테이블 접근 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="시스템 테이블의 일반 사용자 계정 접근 제한 설정 적용 여부를 점검하여 일반 사용자 계정 유출 시 발생할 수 있는 비인가자의 시스템 테이블 접근 위험을 차단하기 위함"
GUIDELINE_THREAT="시스템 테이블의 일반 사용자 계정 접근 제한 설정이 되어 있지 않을 경우 Object, 사용자, 테이블 및 뷰, 작업 내역 등의 시스템 테이블에 저장된 정보가 누출될 수 있음"
GUIDELINE_CRITERIA_GOOD="시스템 테이블에 DBA만 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_CRITERIA_BAD="시스템 테이블에 DBA 외 일반 사용자 계정이 접근 가능하도록 설정되어 있는 경우"
GUIDELINE_REMEDIATION="시스템 테이블에 일반 사용자 계정이 접근할 수 없도록 설정"

# mysql 시스템 스키마 접근을 승인한 계정을 사용자@호스트 형식으로 기록합니다.
# 필수 역할 또는 mysql 스키마에 대한 부분 권한 취소가 있으면 유효 권한을 수동으로 확인합니다.
diagnose_mysql_account_inventory \
    "${CIIP_MYSQL_SYSTEM_TABLE_APPROVED_ADMINS:-}" ""
