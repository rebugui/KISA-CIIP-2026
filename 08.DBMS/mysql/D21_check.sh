#!/bin/bash
# ============================================================================
# @Project: KISA-CIIP-2026 Vulnerability Assessment Scripts
# @Copyright: Copyright (c) 2026 Yang Uhyeok (양우혁). All rights reserved.
# @Last Updated: 2026-12-21
# ============================================================================
# [점검 항목 상세]
# @ID          : D-21
# @Category    : DBMS (Database Management System)
# @Platform    : MySQL
# @Severity    : 중
# @Title       : 인가되지 않은 GRANTOPTION 사용 제한
# @Description : MySQL 직접 GRANT OPTION 부여를 승인 계정과 대조
# @Reference   : 2026 KISA 주요정보통신기반시설 기술적 취약점 분석·평가 상세 가이드
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/lib/mysql.sh" || exit 1

ITEM_ID="D-21"
ITEM_NAME="인가되지 않은 GRANTOPTION 사용 제한"
SEVERITY="중"

GUIDELINE_PURPOSE="GRANTOPTION을 ROLE에 의해 설정하여 권한의 남용을 방지하고, 안정성을 확보하기 위함"
GUIDELINE_THREAT="일반 사용자에게 GRANT OPTION이 부여된 경우, 일반 사용자가 Object 소유자인 것과 같이 다른 일반 사용자에게 권한을 부여할 수 있어 권한의 무분별한 확산으로 인한 중요 정보의 유출 등의 위험이 존재함"
GUIDELINE_CRITERIA_GOOD="WITH GRANT OPTION이 ROLE에 의하여 설정된 경우"
GUIDELINE_CRITERIA_BAD="WITH GRANT OPTION이 ROLE에 의하여 설정되지 않은 경우"
GUIDELINE_REMEDIATION="WITH GRANT OPTION이 ROLE에 의하여 설정되도록 변경"

# ACCOUNT: 직접 부여(잠긴 사용자 계정 포함). REVIEW: 역할인지 사용자 계정인지 확정할 수 없거나
# 누구에게도 부여하지 않은 역할. 부여된 역할(role_edges, mandatory_roles)은 제외한다.
mysql_item_sql() {
    cat <<'SQL'
-- MySQL 8.x. Run with full grant catalog visibility.
WITH grantees AS (
        SELECT User, Host FROM mysql.user WHERE Grant_priv = 'Y'
        UNION SELECT User, Host FROM mysql.db WHERE Grant_priv = 'Y'
        UNION SELECT User, Host FROM mysql.tables_priv WHERE FIND_IN_SET('Grant', Table_priv)
        UNION SELECT User, Host FROM mysql.procs_priv WHERE FIND_IN_SET('Grant', Proc_priv)
        UNION SELECT User, Host FROM mysql.global_grants WHERE WITH_GRANT_OPTION = 'Y'
        UNION SELECT User, Host FROM mysql.proxies_priv WHERE With_grant = 1
), m (s) AS (
    SELECT REPLACE(REPLACE(REPLACE(REPLACE(@@GLOBAL.mandatory_roles, '`', ''), CHAR(39), ''), '"', ''), ' ', '')
), holders AS (
    SELECT CONCAT(u.User, '@', u.Host) AS account, u.account_locked AS locked,
           u.account_locked = 'Y' AND u.password_expired = 'Y' AND u.authentication_string = '' AS role_like,
           EXISTS (SELECT 1 FROM mysql.role_edges r
                   WHERE BINARY r.FROM_USER = BINARY u.User AND r.FROM_HOST = u.Host)
             OR FIND_IN_SET(BINARY CONCAT(u.User, '@', u.Host), BINARY m.s)
             OR (u.Host = '%' AND FIND_IN_SET(BINARY u.User, BINARY m.s)) AS granted
    FROM grantees g JOIN mysql.user u ON BINARY g.User = BINARY u.User AND g.Host = u.Host
    CROSS JOIN m
    WHERE NOT (u.User IN ('mysql.sys','mysql.session','mysql.infoschema') AND u.Host = 'localhost' AND u.account_locked = 'Y')
), accounts AS (
    SELECT account, CASE
        WHEN locked = 'N' THEN 'ACCOUNT'
        WHEN role_like AND granted THEN 'ROLE'
        WHEN role_like OR granted THEN 'REVIEW'
        ELSE 'ACCOUNT' END AS kind
    FROM holders
)
SELECT CONCAT('CIIP:D21:COUNT:', COUNT(*), ':END') FROM accounts WHERE kind = 'ACCOUNT'
UNION ALL
SELECT CONCAT('CIIP:D21:', kind, ':', account, ':END') FROM accounts WHERE kind <> 'ROLE';
SQL
}

# 5.7 has no roles: every holder is a user account.
mysql_item_sql57() {
    local holders="SELECT u.User, u.Host FROM mysql.user u JOIN (
        SELECT User, Host FROM mysql.user WHERE Grant_priv = 'Y'
        UNION SELECT User, Host FROM mysql.db WHERE Grant_priv = 'Y'
        UNION SELECT User, Host FROM mysql.tables_priv WHERE FIND_IN_SET('Grant', Table_priv)
        UNION SELECT User, Host FROM mysql.procs_priv WHERE FIND_IN_SET('Grant', Proc_priv)
        UNION SELECT User, Host FROM mysql.proxies_priv WHERE With_grant = 1
    ) g ON g.User = u.User AND g.Host = u.Host
    WHERE NOT (u.User IN ('mysql.sys','mysql.session','mysql.infoschema') AND u.Host = 'localhost' AND u.account_locked = 'Y')"
    printf "SELECT CONCAT('CIIP:D21:COUNT:', COUNT(*), ':END') FROM (%s) AS accounts\n" "$holders"
    printf "UNION ALL SELECT CONCAT('CIIP:D21:ACCOUNT:', User, '@', Host, ':END') FROM (%s) AS holder;\n" "$holders"
}

if [[ "${1:-}" == --print-evidence-sql ]]; then mysql_print_item_export; exit; fi

# 승인된 직접 재부여 계정을 사용자@호스트 형식으로 한 줄씩 지정합니다.
with_mysql_item_inventory \
    "${CIIP_MYSQL_GRANT_OPTION_APPROVED_ADMINS:-}" ""
